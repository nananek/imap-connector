package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
)

var ErrNotFound = errors.New("email not found")

// Config は IMAP 接続設定。DB には暗号化されて保存される。
type Config struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type Address struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

type Mailbox struct {
	Name       string   `json:"name"`
	Delimiter  string   `json:"delimiter"`
	Attributes []string `json:"attributes"`
}

type Attachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Size        int64  `json:"size"`
}

// Summary は検索結果 1 件分の生データ。リダクションは呼び出し側で行う。
type Summary struct {
	UID            uint32
	Subject        string
	From           Address
	To             []Address
	Date           *time.Time
	IsSeen         bool
	HasAttachments bool
	TextPreview    string
	Mailbox        string
}

// Email は 1 通分の生データ。リダクションと文字数制限は呼び出し側で行う。
type Email struct {
	UID         uint32
	Mailbox     string
	MessageID   string
	Subject     string
	From        Address
	To          []Address
	Cc          []Address
	Date        *time.Time
	IsSeen      bool
	TextBody    string
	Attachments []Attachment
}

type SearchOptions struct {
	Mailbox     string
	UnreadOnly  bool
	FromAddress string
	Subject     string
	Since       *time.Time
	Before      *time.Time
	Query       string
	Limit       int
	Offset      int
}

// Service は MCP ツールが利用するメール操作の抽象。
type Service interface {
	ListMailboxes(ctx context.Context, cfg Config) ([]Mailbox, error)
	Search(ctx context.Context, cfg Config, opts SearchOptions) ([]Summary, error)
	Get(ctx context.Context, cfg Config, mailbox string, uid uint32) (*Email, error)
	MarkRead(ctx context.Context, cfg Config, mailbox string, uid uint32) error
	TestConnection(ctx context.Context, cfg Config) error
}

// IMAPService は go-imap/v2 を使う Service 実装。
// ツール呼び出しごとに接続・ログイン・ログアウトする。
type IMAPService struct {
	sem       chan struct{}
	timeout   time.Duration
	tlsConfig *tls.Config // テスト用の上書き。本番では nil。
}

func NewIMAPService() *IMAPService {
	return &IMAPService{
		sem:     make(chan struct{}, 4),
		timeout: 60 * time.Second,
	}
}

func (s *IMAPService) TestConnection(ctx context.Context, cfg Config) error {
	return s.withConn(ctx, cfg, func(*imapclient.Client) error { return nil })
}

func (s *IMAPService) ListMailboxes(ctx context.Context, cfg Config) ([]Mailbox, error) {
	out := make([]Mailbox, 0)
	err := s.withConn(ctx, cfg, func(c *imapclient.Client) error {
		data, err := c.List("", "*", nil).Collect()
		if err != nil {
			return fmt.Errorf("list mailboxes: %w", err)
		}
		for _, item := range data {
			if item == nil {
				continue
			}
			attrs := make([]string, 0, len(item.Attrs))
			for _, a := range item.Attrs {
				attrs = append(attrs, string(a))
			}
			delimiter := ""
			if item.Delim != 0 {
				delimiter = string(item.Delim)
			}
			out = append(out, Mailbox{
				Name:       item.Mailbox,
				Delimiter:  delimiter,
				Attributes: attrs,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *IMAPService) Search(ctx context.Context, cfg Config, opts SearchOptions) ([]Summary, error) {
	if err := ValidateMailbox(opts.Mailbox); err != nil {
		return nil, err
	}
	if err := ValidateLimit(opts.Limit); err != nil {
		return nil, err
	}
	if opts.Offset < 0 {
		return nil, errors.New("offset must be >= 0")
	}

	out := make([]Summary, 0)
	err := s.withConn(ctx, cfg, func(c *imapclient.Client) error {
		if _, err := c.Select(opts.Mailbox, &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
			return fmt.Errorf("select mailbox: %w", err)
		}
		criteria := &imap.SearchCriteria{}
		if opts.UnreadOnly {
			criteria.NotFlag = []imap.Flag{imap.FlagSeen}
		}
		if opts.FromAddress != "" {
			criteria.Header = append(criteria.Header, imap.SearchCriteriaHeaderField{Key: "FROM", Value: opts.FromAddress})
		}
		if opts.Subject != "" {
			criteria.Header = append(criteria.Header, imap.SearchCriteriaHeaderField{Key: "SUBJECT", Value: opts.Subject})
		}
		if opts.Since != nil {
			criteria.Since = *opts.Since
		}
		if opts.Before != nil {
			criteria.Before = *opts.Before
		}
		if opts.Query != "" {
			criteria.Or = append(criteria.Or, [2]imap.SearchCriteria{
				{Header: []imap.SearchCriteriaHeaderField{{Key: "SUBJECT", Value: opts.Query}}},
				{Body: []string{opts.Query}},
			})
		}

		data, err := c.UIDSearch(criteria, nil).Wait()
		if err != nil {
			return fmt.Errorf("search mailbox: %w", err)
		}
		uids := data.AllUIDs()
		sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
		// 新しい UID が先頭になるように並べる。
		for i, j := 0, len(uids)-1; i < j; i, j = i+1, j-1 {
			uids[i], uids[j] = uids[j], uids[i]
		}
		if opts.Offset >= len(uids) {
			return nil
		}
		end := opts.Offset + opts.Limit
		if end > len(uids) {
			end = len(uids)
		}
		page := uids[opts.Offset:end]
		if len(page) == 0 {
			return nil
		}

		headerSection := &imap.FetchItemBodySection{Specifier: imap.PartSpecifierHeader, Peek: true}
		bodySection := &imap.FetchItemBodySection{
			Specifier: imap.PartSpecifierText,
			Peek:      true,
			Partial:   &imap.SectionPartial{Offset: 0, Size: 4096},
		}
		fetchOpts := &imap.FetchOptions{
			UID:           true,
			Flags:         true,
			BodyStructure: &imap.FetchItemBodyStructure{},
			BodySection:   []*imap.FetchItemBodySection{headerSection, bodySection},
		}
		bufs, err := c.Fetch(imap.UIDSetNum(page...), fetchOpts).Collect()
		if err != nil {
			return fmt.Errorf("fetch summaries: %w", err)
		}
		byUID := make(map[uint32]*imapclient.FetchMessageBuffer, len(bufs))
		for _, buf := range bufs {
			if buf != nil {
				byUID[uint32(buf.UID)] = buf
			}
		}

		for _, uid := range page {
			buf := byUID[uint32(uid)]
			if buf == nil {
				continue
			}
			raw := make([]byte, 0, len(buf.FindBodySection(headerSection))+len(buf.FindBodySection(bodySection)))
			raw = append(raw, buf.FindBodySection(headerSection)...)
			raw = append(raw, buf.FindBodySection(bodySection)...)
			parsed, err := parseMessage(raw, parseOptions{maxInlineBytes: 16 * 1024})
			if err != nil {
				parsed = &parsedMessage{}
			}
			summary := Summary{
				UID:            uint32(uid),
				Subject:        parsed.Subject,
				From:           firstAddress(parsed.From),
				To:             parsed.To,
				Date:           parsed.Date,
				IsSeen:         hasFlag(buf.Flags, imap.FlagSeen),
				HasAttachments: bodyHasAttachments(buf.BodyStructure),
				TextPreview:    parsed.TextBody,
				Mailbox:        opts.Mailbox,
			}
			out = append(out, summary)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *IMAPService) Get(ctx context.Context, cfg Config, mailbox string, uid uint32) (*Email, error) {
	if err := ValidateMailbox(mailbox); err != nil {
		return nil, err
	}
	var out *Email
	err := s.withConn(ctx, cfg, func(c *imapclient.Client) error {
		if _, err := c.Select(mailbox, &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
			return fmt.Errorf("select mailbox: %w", err)
		}
		section := &imap.FetchItemBodySection{Peek: true}
		opts := &imap.FetchOptions{
			UID:         true,
			Flags:       true,
			BodySection: []*imap.FetchItemBodySection{section},
		}
		bufs, err := c.Fetch(imap.UIDSetNum(imap.UID(uid)), opts).Collect()
		if err != nil {
			return fmt.Errorf("fetch email: %w", err)
		}
		if len(bufs) == 0 || bufs[0] == nil {
			return ErrNotFound
		}
		buf := bufs[0]
		raw := buf.FindBodySection(section)
		if raw == nil && len(buf.BodySection) > 0 {
			raw = buf.BodySection[0].Bytes
		}
		if len(raw) == 0 {
			return ErrNotFound
		}
		parsed, err := parseMessage(raw, parseOptions{collectAttachments: true})
		if err != nil {
			return fmt.Errorf("parse email: %w", err)
		}
		out = &Email{
			UID:         uint32(uid),
			Mailbox:     mailbox,
			MessageID:   parsed.MessageID,
			Subject:     parsed.Subject,
			From:        firstAddress(parsed.From),
			To:          parsed.To,
			Cc:          parsed.Cc,
			Date:        parsed.Date,
			IsSeen:      hasFlag(buf.Flags, imap.FlagSeen),
			TextBody:    parsed.TextBody,
			Attachments: parsed.Attachments,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *IMAPService) MarkRead(ctx context.Context, cfg Config, mailbox string, uid uint32) error {
	if err := ValidateMailbox(mailbox); err != nil {
		return err
	}
	return s.withConn(ctx, cfg, func(c *imapclient.Client) error {
		if _, err := c.Select(mailbox, &imap.SelectOptions{ReadOnly: false}).Wait(); err != nil {
			return fmt.Errorf("select mailbox: %w", err)
		}
		found, err := c.UIDSearch(&imap.SearchCriteria{
			UID: []imap.UIDSet{imap.UIDSetNum(imap.UID(uid))},
		}, nil).Wait()
		if err != nil {
			return fmt.Errorf("check uid: %w", err)
		}
		exists := false
		for _, got := range found.AllUIDs() {
			if uint32(got) == uid {
				exists = true
				break
			}
		}
		if !exists {
			return ErrNotFound
		}
		cmd := c.Store(imap.UIDSetNum(imap.UID(uid)), &imap.StoreFlags{
			Op:     imap.StoreFlagsAdd,
			Silent: true,
			Flags:  []imap.Flag{imap.FlagSeen},
		}, nil)
		if err := cmd.Close(); err != nil {
			return fmt.Errorf("mark seen: %w", err)
		}
		return nil
	})
}

func (s *IMAPService) withConn(ctx context.Context, cfg Config, fn func(*imapclient.Client) error) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-s.sem }()

	if s.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.timeout)
		defer cancel()
	}
	c, err := s.dial(ctx, cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	defer func() { _ = c.Logout().Wait() }()
	return fn(c)
}

func (s *IMAPService) dial(ctx context.Context, cfg Config) (*imapclient.Client, error) {
	var tlsCfg *tls.Config
	if s.tlsConfig != nil {
		tlsCfg = s.tlsConfig.Clone()
	} else {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if tlsCfg.ServerName == "" {
		tlsCfg.ServerName = cfg.Host
	}
	if tlsCfg.MinVersion == 0 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}
	if tlsCfg.NextProtos == nil {
		tlsCfg.NextProtos = []string{"imap"}
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 20 * time.Second},
		Config:    tlsCfg,
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial imap: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	c := imapclient.New(conn, nil)
	if err := c.WaitGreeting(); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("imap greeting: %w", err)
	}
	if err := c.Login(cfg.Username, cfg.Password).Wait(); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("imap login: %w", err)
	}
	return c, nil
}

func firstAddress(list []Address) Address {
	if len(list) > 0 {
		return list[0]
	}
	return Address{}
}

func hasFlag(flags []imap.Flag, want imap.Flag) bool {
	for _, f := range flags {
		if f == want {
			return true
		}
	}
	return false
}

func bodyHasAttachments(bs imap.BodyStructure) bool {
	if bs == nil {
		return false
	}
	found := false
	bs.Walk(func(_ []int, part imap.BodyStructure) bool {
		if sp, ok := part.(*imap.BodyStructureSinglePart); ok && sp.Filename() != "" {
			found = true
			return false
		}
		return true
	})
	return found
}
