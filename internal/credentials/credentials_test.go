package credentials

import (
	"errors"
	"testing"
	"time"

	"github.com/nananek/imap-connector/internal/mail"
	"github.com/nananek/imap-connector/internal/redact"
	"github.com/nananek/imap-connector/internal/settings"
	"github.com/nananek/imap-connector/internal/store"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestIssueAndAuthenticate(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	cfg := mail.Config{Host: "imap.example.com", Port: 993, Username: "me@example.com", Password: "app-password"}

	token, err := svc.Issue("Muse", cfg)
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	if token == "" {
		t.Fatal("Issue() returned empty token")
	}

	row, err := st.GetMCPCredential()
	if err != nil || row == nil {
		t.Fatalf("GetMCPCredential() = %v, %v", row, err)
	}
	if string(row.Ciphertext) == "" || string(row.TokenHash) == token {
		t.Fatalf("credential row stores unexpected values")
	}

	got, err := svc.Authenticate(token)
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if *got != cfg {
		t.Fatalf("Authenticate() = %+v, want %+v", *got, cfg)
	}

	info, err := svc.Info()
	if err != nil || info == nil {
		t.Fatalf("Info() = %v, %v", info, err)
	}
	if info.Host != cfg.Host || info.Port != 993 || info.Username != cfg.Username {
		t.Fatalf("Info() = %+v", info)
	}
	if info.LastUsedAt == nil {
		t.Fatalf("LastUsedAt was not updated")
	}

	if _, err := svc.Authenticate("mcp_wrong"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong token error = %v, want ErrUnauthorized", err)
	}
}

func TestMetadataTamperingFailsDecryption(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	cfg := mail.Config{Host: "imap.example.com", Port: 993, Username: "me@example.com", Password: "app-password"}
	token, err := svc.Issue("Muse", cfg)
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	row, err := st.GetMCPCredential()
	if err != nil || row == nil {
		t.Fatalf("GetMCPCredential() = %v, %v", row, err)
	}
	row.Host = "attacker.example.com"
	row.CreatedAt = time.Now().UTC()
	if err := st.SaveMCPCredential(*row); err != nil {
		t.Fatalf("SaveMCPCredential() error = %v", err)
	}
	if _, err := svc.Authenticate(token); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tampered metadata error = %v, want ErrDecryptFailed", err)
	}
}

func TestReissueInvalidatesOldTokenAndInfoNil(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	if info, err := svc.Info(); err != nil || info != nil {
		t.Fatalf("Info() before issue = %v, %v", info, err)
	}
	cfg := mail.Config{Host: "imap.example.com", Port: 993, Username: "me", Password: "pw-one"}
	first, err := svc.Issue("one", cfg)
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	cfg.Password = "pw-two"
	second, err := svc.Issue("two", cfg)
	if err != nil {
		t.Fatalf("Issue() second error = %v", err)
	}
	if _, err := svc.Authenticate(first); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("old token error = %v, want ErrUnauthorized", err)
	}
	got, err := svc.Authenticate(second)
	if err != nil || got.Password != "pw-two" {
		t.Fatalf("new token auth = %+v, %v", got, err)
	}
}

func TestSettingsDefaultsAndRoundTrip(t *testing.T) {
	st := newTestStore(t)
	g, err := settings.LoadGeneral(st)
	if err != nil {
		t.Fatalf("LoadGeneral() error = %v", err)
	}
	if g.DefaultMailbox != "INBOX" || g.MaxBodyChars != 50_000 {
		t.Fatalf("default general = %+v", g)
	}
	if err := settings.SaveGeneral(st, settings.General{DefaultMailbox: "Archive", MaxBodyChars: 1000}, time.Now()); err != nil {
		t.Fatalf("SaveGeneral() error = %v", err)
	}
	g, err = settings.LoadGeneral(st)
	if err != nil || g.DefaultMailbox != "Archive" || g.MaxBodyChars != 1000 {
		t.Fatalf("LoadGeneral() after save = %+v, %v", g, err)
	}
	if err := settings.SaveGeneral(st, settings.General{DefaultMailbox: "bad(mailbox", MaxBodyChars: 1000}, time.Now()); err == nil {
		t.Fatalf("SaveGeneral() accepted invalid mailbox")
	}

	cfg, err := settings.LoadRedaction(st)
	if err != nil {
		t.Fatalf("LoadRedaction() error = %v", err)
	}
	if !cfg.RedactEmails || !cfg.RedactPhones || !cfg.RedactSecrets || cfg.RedactHeaderAddresses {
		t.Fatalf("unexpected default redaction config: %+v", cfg)
	}
	cfg.Names = []string{"山田太郎"}
	cfg.CustomRules = []redact.CustomRule{{Label: "X", Pattern: "foo", Enabled: true}}
	if err := settings.SaveRedaction(st, cfg, time.Now()); err != nil {
		t.Fatalf("SaveRedaction() error = %v", err)
	}
	cfg2, err := settings.LoadRedaction(st)
	if err != nil || len(cfg2.Names) != 1 || len(cfg2.CustomRules) != 1 {
		t.Fatalf("LoadRedaction() after save = %+v, %v", cfg2, err)
	}
}
