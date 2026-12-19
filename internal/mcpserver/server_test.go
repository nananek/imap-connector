package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/nananek/imap-connector/internal/credentials"
	"github.com/nananek/imap-connector/internal/mail"
	"github.com/nananek/imap-connector/internal/redact"
	"github.com/nananek/imap-connector/internal/settings"
	"github.com/nananek/imap-connector/internal/store"
)

type fakeMail struct {
	mu          sync.Mutex
	boxes       []mail.Mailbox
	summaries   []mail.Summary
	email       *mail.Email
	markErr     error
	searchErr   error
	getErr      error
	lastSearch  mail.SearchOptions
	lastGetMail string
	lastGetUID  uint32
	lastMarkUID uint32
	listErr     error
}

func (f *fakeMail) ListMailboxes(context.Context, mail.Config) ([]mail.Mailbox, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.boxes, nil
}

func (f *fakeMail) Search(_ context.Context, _ mail.Config, opts mail.SearchOptions) ([]mail.Summary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastSearch = opts
	if f.searchErr != nil {
		return nil, f.searchErr
	}
	return f.summaries, nil
}

func (f *fakeMail) Get(_ context.Context, _ mail.Config, mailbox string, uid uint32) (*mail.Email, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastGetMail = mailbox
	f.lastGetUID = uid
	if f.getErr != nil {
		return nil, f.getErr
	}
	if f.email == nil {
		return nil, mail.ErrNotFound
	}
	return f.email, nil
}

func (f *fakeMail) MarkRead(_ context.Context, _ mail.Config, mailbox string, uid uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastMarkUID = uid
	f.lastGetMail = mailbox
	return f.markErr
}

func (f *fakeMail) TestConnection(context.Context, mail.Config) error { return nil }

type authRoundTripper struct {
	token string
	base  http.RoundTripper
}

func (t *authRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(clone)
}

func setupMCPTest(t *testing.T, fake *fakeMail) (*httptest.Server, string, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	creds := credentials.New(st)
	token, err := creds.Issue("Muse", mail.Config{Host: "imap.example.com", Port: 993, Username: "me", Password: "pw"})
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	now := time.Now().UTC()
	if err := settings.SaveGeneral(st, settings.General{DefaultMailbox: "INBOX", MaxBodyChars: 100}, now); err != nil {
		t.Fatalf("SaveGeneral() error = %v", err)
	}
	red := redact.DefaultConfig()
	red.Names = []string{"山田", "山田太郎"}
	if err := settings.SaveRedaction(st, red, now); err != nil {
		t.Fatalf("SaveRedaction() error = %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(fake, creds, st, logger)
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts, token, st
}

func connectMCP(t *testing.T, endpoint, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	httpClient := &http.Client{
		Transport: &authRoundTripper{token: token, base: http.DefaultTransport},
	}
	transport := &mcp.StreamableClientTransport{
		Endpoint:             endpoint,
		HTTPClient:           httpClient,
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("client.Connect() error = %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func textOf(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if res == nil || len(res.Content) == 0 {
		t.Fatalf("empty tool result: %+v", res)
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("unexpected content type: %T", res.Content[0])
	}
	return text.Text
}

func callTool(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool(%s) error = %v", name, err)
	}
	return res
}

func TestMCPAuthorization(t *testing.T) {
	fake := &fakeMail{}
	ts, _, _ := setupMCPTest(t, fake)

	req, _ := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request error = %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", res.StatusCode)
	}
	if res.Header.Get("WWW-Authenticate") == "" {
		t.Errorf("missing WWW-Authenticate header")
	}

	req2, _ := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(`{}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Accept", "application/json, text/event-stream")
	req2.Header.Set("Authorization", "Bearer mcp_wrong")
	res2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("request error = %v", err)
	}
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", res2.StatusCode)
	}
}

func TestMCPToolsAndRedaction(t *testing.T) {
	date := time.Date(2026, 12, 19, 10, 0, 0, 0, time.FixedZone("JST", 9*3600))
	fake := &fakeMail{
		boxes: []mail.Mailbox{{Name: "INBOX", Delimiter: "/", Attributes: []string{"\\HasNoChildren"}}},
		summaries: []mail.Summary{{
			UID:            7,
			Subject:        "山田からの連絡",
			From:           mail.Address{Name: "山田太郎", Address: "taro@example.com"},
			To:             []mail.Address{{Name: "自分", Address: "me@example.com"}},
			Date:           &date,
			IsSeen:         false,
			HasAttachments: true,
			TextPreview:    "山田太郎です taro@example.com 090-1234-5678 password=secret123",
			Mailbox:        "INBOX",
		}},
		email: &mail.Email{
			UID:       7,
			Mailbox:   "INBOX",
			MessageID: "<id@example.com>",
			Subject:   "山田からの連絡",
			From:      mail.Address{Name: "山田太郎", Address: "taro@example.com"},
			To:        []mail.Address{{Name: "自分", Address: "me@example.com"}},
			Cc:        []mail.Address{{Name: "", Address: "cc@example.com"}},
			Date:      &date,
			IsSeen:    true,
			TextBody:  strings.Repeat("山田太郎 taro@example.com ", 20),
			Attachments: []mail.Attachment{{
				Filename: "山田_report.pdf", ContentType: "application/pdf", Size: 123,
			}},
		},
	}
	ts, token, _ := setupMCPTest(t, fake)
	session := connectMCP(t, ts.URL, token)
	ctx := context.Background()

	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools() error = %v", err)
	}
	if len(list.Tools) != 4 {
		t.Fatalf("tools count = %d, want 4", len(list.Tools))
	}
	toolByName := map[string]*mcp.Tool{}
	for _, tool := range list.Tools {
		toolByName[tool.Name] = tool
	}
	for _, name := range []string{"list_mailboxes", "search_emails", "get_email", "mark_email_read"} {
		if toolByName[name] == nil {
			t.Fatalf("missing tool %s", name)
		}
	}
	if !strings.Contains(toolByName["search_emails"].Description, "untrusted data") {
		t.Errorf("search description lacks untrusted-data warning")
	}
	if !strings.Contains(toolByName["mark_email_read"].Description, "explicitly") {
		t.Errorf("mark_email_read description lacks explicit-only warning")
	}

	res := callTool(t, session, "list_mailboxes", map[string]any{})
	if res.IsError {
		t.Fatalf("list_mailboxes error: %s", textOf(t, res))
	}
	var boxes struct {
		Mailboxes []mail.Mailbox `json:"mailboxes"`
	}
	if err := json.Unmarshal([]byte(textOf(t, res)), &boxes); err != nil || len(boxes.Mailboxes) != 1 {
		t.Fatalf("list_mailboxes result = %s, err = %v", textOf(t, res), err)
	}

	res = callTool(t, session, "search_emails", map[string]any{
		"unread_only": true,
		"since":       "2026-12-01",
		"limit":       5,
		"offset":      2,
	})
	if res.IsError {
		t.Fatalf("search_emails error: %s", textOf(t, res))
	}
	if fake.lastSearch.Mailbox != "INBOX" || !fake.lastSearch.UnreadOnly || fake.lastSearch.Limit != 5 || fake.lastSearch.Offset != 2 {
		t.Errorf("search options = %+v", fake.lastSearch)
	}
	if fake.lastSearch.Since == nil || fake.lastSearch.Since.Format("2006-01-02") != "2026-12-01" {
		t.Errorf("search since = %v", fake.lastSearch.Since)
	}
	var searchResult struct {
		Mailbox string           `json:"mailbox"`
		Limit   int              `json:"limit"`
		Offset  int              `json:"offset"`
		Results []map[string]any `json:"results"`
	}
	if err := json.Unmarshal([]byte(textOf(t, res)), &searchResult); err != nil {
		t.Fatalf("unmarshal search result: %v", err)
	}
	if searchResult.Mailbox != "INBOX" || searchResult.Limit != 5 || searchResult.Offset != 2 || len(searchResult.Results) != 1 {
		t.Fatalf("search result = %+v", searchResult)
	}
	item := searchResult.Results[0]
	if item["subject"] != "[REDACTED:NAME]からの連絡" {
		t.Errorf("subject = %v", item["subject"])
	}
	from := item["from"].(map[string]any)
	if from["name"] != "[REDACTED:NAME]" || from["address"] != "taro@example.com" {
		t.Errorf("from = %+v", from)
	}
	snippet := item["snippet"].(string)
	for _, leaked := range []string{"山田太郎", "taro@example.com", "090-1234-5678", "secret123"} {
		if strings.Contains(snippet, leaked) {
			t.Errorf("snippet leaked %q: %s", leaked, snippet)
		}
	}
	if !strings.Contains(snippet, "[REDACTED:NAME]") || !strings.Contains(snippet, "[REDACTED:EMAIL]") || !strings.Contains(snippet, "[REDACTED:PHONE]") || !strings.Contains(snippet, "[REDACTED:SECRET]") {
		t.Errorf("snippet missing labels: %s", snippet)
	}
	if item["has_attachments"] != true || item["is_seen"] != false {
		t.Errorf("flags = %v / %v", item["has_attachments"], item["is_seen"])
	}
	if item["date"] != "2026-12-19T10:00:00+09:00" {
		t.Errorf("date = %v", item["date"])
	}

	// 既定の limit とメールボックス、および入力検証。
	res = callTool(t, session, "search_emails", map[string]any{})
	if res.IsError {
		t.Fatalf("search_emails default error: %s", textOf(t, res))
	}
	if fake.lastSearch.Mailbox != "INBOX" || fake.lastSearch.Limit != 20 || fake.lastSearch.Offset != 0 {
		t.Errorf("default search options = %+v", fake.lastSearch)
	}
	res = callTool(t, session, "search_emails", map[string]any{"mailbox": "bad(mailbox"})
	if !res.IsError || !strings.Contains(textOf(t, res), "mailbox") {
		t.Errorf("invalid mailbox result = isError %v, %s", res.IsError, textOf(t, res))
	}

	res = callTool(t, session, "get_email", map[string]any{"uid": 7})
	if res.IsError {
		t.Fatalf("get_email error: %s", textOf(t, res))
	}
	var emailResult struct {
		UID         int                 `json:"uid"`
		Subject     string              `json:"subject"`
		From        map[string]string   `json:"from"`
		CC          []map[string]string `json:"cc"`
		TextBody    string              `json:"text_body"`
		Truncated   bool                `json:"text_body_truncated"`
		Attachments []struct {
			Filename    string `json:"filename"`
			ContentType string `json:"content_type"`
			Size        int64  `json:"size"`
		} `json:"attachments"`
		MessageID string `json:"message_id"`
	}
	if err := json.Unmarshal([]byte(textOf(t, res)), &emailResult); err != nil {
		t.Fatalf("unmarshal get_email: %v", err)
	}
	if emailResult.UID != 7 || emailResult.Subject != "[REDACTED:NAME]からの連絡" {
		t.Errorf("get_email metadata = %+v", emailResult)
	}
	if emailResult.From["name"] != "[REDACTED:NAME]" || emailResult.From["address"] != "taro@example.com" {
		t.Errorf("get_email from = %+v", emailResult.From)
	}
	if len(emailResult.CC) != 1 || emailResult.CC[0]["address"] != "cc@example.com" {
		t.Errorf("get_email cc = %+v", emailResult.CC)
	}
	if !emailResult.Truncated || len([]rune(emailResult.TextBody)) != 100 {
		t.Errorf("get_email body truncated=%v len=%d", emailResult.Truncated, len([]rune(emailResult.TextBody)))
	}
	for _, leaked := range []string{"山田太郎", "taro@example.com"} {
		if strings.Contains(emailResult.TextBody, leaked) {
			t.Errorf("body leaked %q", leaked)
		}
	}
	if len(emailResult.Attachments) != 1 || emailResult.Attachments[0].Filename != "[REDACTED:NAME]_report.pdf" || emailResult.Attachments[0].Size != 123 {
		t.Errorf("attachments = %+v", emailResult.Attachments)
	}
	if emailResult.MessageID != "<id@example.com>" {
		t.Errorf("message_id = %q", emailResult.MessageID)
	}

	res = callTool(t, session, "mark_email_read", map[string]any{"uid": 7, "mailbox": "Archive"})
	if res.IsError {
		t.Fatalf("mark_email_read error: %s", textOf(t, res))
	}
	if fake.lastMarkUID != 7 || fake.lastGetMail != "Archive" {
		t.Errorf("mark read args = uid %d mailbox %q", fake.lastMarkUID, fake.lastGetMail)
	}
	var markResult map[string]any
	if err := json.Unmarshal([]byte(textOf(t, res)), &markResult); err != nil {
		t.Fatalf("unmarshal mark result: %v", err)
	}
	if markResult["is_seen"] != true || markResult["mailbox"] != "Archive" {
		t.Errorf("mark result = %+v", markResult)
	}

	fake.markErr = mail.ErrNotFound
	res = callTool(t, session, "mark_email_read", map[string]any{"uid": 999})
	if !res.IsError || !strings.Contains(textOf(t, res), "email not found") {
		t.Errorf("mark missing result = isError %v, %s", res.IsError, textOf(t, res))
	}
	fake.searchErr = errors.New("imap down")
	res = callTool(t, session, "search_emails", map[string]any{})
	if !res.IsError || strings.Contains(textOf(t, res), "imap down") || !strings.Contains(textOf(t, res), "IMAP operation failed") {
		t.Errorf("generic imap error result = isError %v, %s", res.IsError, textOf(t, res))
	}
}
