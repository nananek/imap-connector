package app

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nananek/imap-connector/internal/auth"
	"github.com/nananek/imap-connector/internal/config"
	"github.com/nananek/imap-connector/internal/credentials"
	"github.com/nananek/imap-connector/internal/mail"
	"github.com/nananek/imap-connector/internal/store"
)

func TestAppRoutingAndHeaders(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	hash, err := auth.HashPassword("initial-password-123")
	if err != nil {
		t.Fatalf("HashPassword() error = %v", err)
	}
	if err := st.CreateAdmin("admin", hash, time.Now().UTC()); err != nil {
		t.Fatalf("CreateAdmin() error = %v", err)
	}
	creds := credentials.New(st)
	token, err := creds.Issue("Muse", mail.Config{Host: "imap.example.com", Port: 993, Username: "me", Password: "pw"})
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	cfg := config.Config{
		ListenAddr:   "127.0.0.1:0",
		DBPath:       "unused",
		AdminUser:    "admin",
		PublicURL:    "https://mail.example.ts.net",
		CookieSecure: true,
	}
	application, err := New(cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("app.New() error = %v", err)
	}
	ts := httptest.NewServer(application.Handler())
	t.Cleanup(ts.Close)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	get := func(path string) *http.Response {
		t.Helper()
		res, err := client.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s error = %v", path, err)
		}
		return res
	}

	res := get("/healthz")
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok"`) {
		t.Fatalf("healthz = %d %s", res.StatusCode, body)
	}
	if res.Header.Get("Content-Security-Policy") == "" || res.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("security headers missing")
	}
	if got := res.Header.Get("Referrer-Policy"); got != "same-origin" {
		t.Errorf("Referrer-Policy = %q", got)
	}

	res = get("/")
	res.Body.Close()
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/admin/" {
		t.Errorf("root = %d %q", res.StatusCode, res.Header.Get("Location"))
	}

	res = get("/admin/")
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/admin/login" {
		t.Errorf("/admin/ = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("admin Cache-Control = %q", res.Header.Get("Cache-Control"))
	}

	res = get("/does-not-exist")
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown path = %d", res.StatusCode)
	}

	// 管理画面への Bearer アクセスは認証として使われない。
	adminReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/admin/", nil)
	adminReq.Header.Set("Authorization", "Bearer "+token)
	res, err = client.Do(adminReq)
	if err != nil {
		t.Fatalf("admin bearer request error = %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/admin/login" {
		t.Errorf("bearer on /admin/ = %d %q", res.StatusCode, res.Header.Get("Location"))
	}

	// /mcp には Bearer が必要。
	mcpReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{}`))
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpReq.Header.Set("Accept", "application/json, text/event-stream")
	res, err = client.Do(mcpReq)
	if err != nil {
		t.Fatalf("mcp unauth request error = %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("/mcp without bearer = %d", res.StatusCode)
	}

	// tailscale serve のように loopback へプロキシされ、Host が tailnet 名でも通ること。
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
	mcpReq, _ = http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(initBody))
	mcpReq.Host = "mail.example.ts.net"
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpReq.Header.Set("Accept", "application/json, text/event-stream")
	mcpReq.Header.Set("Authorization", "Bearer "+token)
	res, err = client.Do(mcpReq)
	if err != nil {
		t.Fatalf("mcp initialize request error = %v", err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/mcp initialize with tailnet Host = %d: %s", res.StatusCode, body)
	}
	if !strings.Contains(string(body), `"serverInfo"`) && !strings.Contains(string(body), `"protocolVersion"`) {
		t.Errorf("unexpected initialize response: %s", body)
	}
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Errorf("initialize response is not JSON: %v (%s)", err, body)
	}
}
