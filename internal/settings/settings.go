package settings

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/nananek/imap-connector/internal/mail"
	"github.com/nananek/imap-connector/internal/redact"
	"github.com/nananek/imap-connector/internal/store"
)

const (
	generalKey   = "general"
	redactionKey = "redaction"

	MinBodyChars     = 100
	MaxBodyChars     = 1_000_000
	defaultBodyChars = 50_000
	defaultMailbox   = "INBOX"
)

// General はメール取得に関する既定値。
type General struct {
	DefaultMailbox string `json:"default_mailbox"`
	MaxBodyChars   int    `json:"max_body_chars"`
}

func DefaultGeneral() General {
	return General{DefaultMailbox: defaultMailbox, MaxBodyChars: defaultBodyChars}
}

func (g General) Normalized() General {
	g.DefaultMailbox = strings.TrimSpace(g.DefaultMailbox)
	return g
}

func (g General) Validate() error {
	g = g.Normalized()
	if err := mail.ValidateMailbox(g.DefaultMailbox); err != nil {
		return fmt.Errorf("default mailbox: %w", err)
	}
	if g.MaxBodyChars < MinBodyChars || g.MaxBodyChars > MaxBodyChars {
		return fmt.Errorf("max body characters must be between %d and %d", MinBodyChars, MaxBodyChars)
	}
	return nil
}

func LoadGeneral(st *store.Store) (General, error) {
	g := DefaultGeneral()
	raw, ok, err := st.GetSetting(generalKey)
	if err != nil {
		return General{}, err
	}
	if !ok {
		return g, nil
	}
	if err := json.Unmarshal([]byte(raw), &g); err != nil {
		return General{}, fmt.Errorf("decode general settings: %w", err)
	}
	g = g.Normalized()
	if err := g.Validate(); err != nil {
		return General{}, err
	}
	return g, nil
}

func SaveGeneral(st *store.Store, g General, now time.Time) error {
	g = g.Normalized()
	if err := g.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return fmt.Errorf("encode general settings: %w", err)
	}
	return st.SetSetting(generalKey, string(raw), now)
}

// DefaultRedaction は既定のリダクション設定を返す。
func DefaultRedaction() redact.Config {
	return redact.DefaultConfig()
}

func LoadRedaction(st *store.Store) (redact.Config, error) {
	cfg := redact.DefaultConfig()
	raw, ok, err := st.GetSetting(redactionKey)
	if err != nil {
		return redact.Config{}, err
	}
	if !ok {
		return cfg, nil
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return redact.Config{}, fmt.Errorf("decode redaction settings: %w", err)
	}
	cfg = cfg.Normalized()
	if err := cfg.Validate(); err != nil {
		return redact.Config{}, fmt.Errorf("invalid redaction settings: %w", err)
	}
	return cfg, nil
}

func SaveRedaction(st *store.Store, cfg redact.Config, now time.Time) error {
	cfg = cfg.Normalized()
	if err := cfg.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("encode redaction settings: %w", err)
	}
	return st.SetSetting(redactionKey, string(raw), now)
}
