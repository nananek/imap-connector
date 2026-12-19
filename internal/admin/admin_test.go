package admin

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nananek/imap-connector/internal/auth"
	"github.com/nananek/imap-connector/internal/config"
	"github.com/nananek/imap-connector/internal/credentials"
	"github.com/nananek/imap-connector/internal/mail"
	"github.com/nananek/imap-connector/internal/settings"
	"github.com/nananek/imap-connector/internal/store"
)

const testAdminPassword = "initial-password-123"

var (
	testHashOnce sync.Once
	testHash     string
	testHashErr  error
)

func adminPasswordHash(t *testing.T) string {
	t.Helper()
	testHashOnce.Do(func() {
		testHash, testHashErr = auth.HashPassword(testAdminPassword)
	})
	if testHashErr != nil {
		t.Fatalf("HashPassword() error = %v", testHashErr)
	}
	return testHash
}

type adminFakeMail struct {
	mu      sync.Mutex
	testErr error
	calls   int
	lastCfg mail.Config
}

func (f *adminFakeMail) TestConnection(_ context.Context, cfg mail.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastCfg = cfg
	return f.testErr
}
func (f *adminFakeMail) ListMailboxes(context.Context, mail.Config) ([]mail.Mailbox, error) {
	return nil, nil
}
func (f *adminFakeMail) Search(context.Context, mail.Config, mail.SearchOptions) ([]mail.Summary, error) {
	return nil, nil
}
func (f *adminFakeMail) Get(context.Context, mail.Config, string, uint32) (*mail.Email, error) {
	return nil, mail.ErrNotFound
}
func (f *adminFakeMail) MarkRead(context.Context, mail.Config, string, uint32) error {
	return nil
}

type adminTestEnv struct {
	server *httptest.Server
	store  *store.Store
	creds  *credentials.Service
	mail   *adminFakeMail
	client *http.Client
}

func setupAdmin(t *testing.T, publicURL string) *adminTestEnv {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.CreateAdmin("admin", adminPasswordHash(t), time.Now().UTC()); err != nil {
		t.Fatalf("CreateAdmin() error = %v", err)
	}
	cfg := config.Config{
		ListenAddr:        "127.0.0.1:0",
		DBPath:            "unused",
		AdminUser:         "admin",
		AdminPasswordHash: adminPasswordHash(t),
		PublicURL:         publicURL,
		CookieSecure:      false,
	}
	creds := credentials.New(st)
	fake := &adminFakeMail{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := New(cfg, st, creds, fake, logger)
	if err != nil {
		t.Fatalf("admin.New() error = %v", err)
	}
	ts := httptest.NewServer(a.Handler())
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &adminTestEnv{server: ts, store: st, creds: creds, mail: fake, client: client}
}

func (e *adminTestEnv) get(t *testing.T, path string) (int, string, http.Header) {
	t.Helper()
	res, err := e.client.Get(e.server.URL + path)
	if err != nil {
		t.Fatalf("GET %s error = %v", path, err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), res.Header
}

func (e *adminTestEnv) postForm(t *testing.T, path string, vals url.Values, headers map[string]string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.server.URL+path, strings.NewReader(vals.Encode()))
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("POST %s error = %v", path, err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), res.Header
}

func (e *adminTestEnv) postJSON(t *testing.T, path string, body string, headers map[string]string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("POST %s error = %v", path, err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), res.Header
}

var csrfInputRe = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

func (e *adminTestEnv) login(t *testing.T) string {
	t.Helper()
	status, body, headers := e.postForm(t, "/admin/login", url.Values{
		"username": {"admin"},
		"password": {testAdminPassword},
	}, nil)
	if status != http.StatusSeeOther || headers.Get("Location") != "/admin/" {
		t.Fatalf("login status=%d location=%q body=%s", status, headers.Get("Location"), body)
	}
	status, body, _ = e.get(t, "/admin/")
	if status != http.StatusOK {
		t.Fatalf("dashboard status=%d", status)
	}
	m := csrfInputRe.FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("csrf token not found in dashboard: %s", body)
	}
	return m[1]
}

func TestPasswordLoginAndPages(t *testing.T) {
	env := setupAdmin(t, "https://mail.example.ts.net")

	status, _, headers := env.get(t, "/admin/")
	if status != http.StatusSeeOther || headers.Get("Location") != "/admin/login" {
		t.Fatalf("unauthenticated /admin/ = %d %q", status, headers.Get("Location"))
	}
	status, body, _ := env.get(t, "/admin/login")
	if status != http.StatusOK || !strings.Contains(body, "管理画面にログイン") {
		t.Fatalf("login page = %d", status)
	}
	if strings.Contains(body, "passkey-login-btn") {
		t.Errorf("login page shows passkey button with no passkeys")
	}
	if !strings.Contains(body, "パスワードでログイン") {
		t.Errorf("login page lacks password form")
	}

	// クロスオリジンのログイン POST は拒否。
	status, _, _ = env.postForm(t, "/admin/login", url.Values{
		"username": {"admin"}, "password": {testAdminPassword},
	}, map[string]string{"Origin": "https://evil.example"})
	if status != http.StatusForbidden {
		t.Fatalf("cross-origin login status = %d", status)
	}

	// Firefox の no-referrer フォーム POST が送る Origin: null も拒否する。
	status, _, _ = env.postForm(t, "/admin/login", url.Values{
		"username": {"admin"}, "password": {testAdminPassword},
	}, map[string]string{"Origin": "null"})
	if status != http.StatusForbidden {
		t.Fatalf("null origin login status = %d", status)
	}

	// 既定ポート・大文字小文字・末尾ドットの差は同じオリジンとして扱う。
	status, _, _ = env.postForm(t, "/admin/login", url.Values{
		"username": {"admin"}, "password": {"wrong-password-123"},
	}, map[string]string{"Origin": "HTTPS://MAIL.EXAMPLE.TS.NET.:443"})
	if status != http.StatusUnauthorized {
		t.Fatalf("normalized origin login status = %d", status)
	}

	status, body, _ = env.postForm(t, "/admin/login", url.Values{
		"username": {"admin"}, "password": {"wrong-password-123"},
	}, nil)
	if status != http.StatusUnauthorized || !strings.Contains(body, "ユーザー名またはパスワードが違います") {
		t.Fatalf("wrong password = %d", status)
	}

	csrf := env.login(t)
	for _, path := range []string{"/admin/", "/admin/imap", "/admin/mail", "/admin/passkeys", "/admin/password"} {
		status, body, _ = env.get(t, path)
		if status != http.StatusOK {
			t.Errorf("GET %s status = %d", path, status)
		}
		if !strings.Contains(body, csrf) {
			t.Errorf("GET %s lacks csrf token", path)
		}
	}

	// CSRF なしのログアウトは拒否、ありは成功。
	status, _, _ = env.postForm(t, "/admin/logout", url.Values{}, nil)
	if status != http.StatusForbidden {
		t.Fatalf("logout without csrf = %d", status)
	}
	status, _, headers = env.postForm(t, "/admin/logout", url.Values{"csrf_token": {csrf}}, nil)
	if status != http.StatusSeeOther || headers.Get("Location") != "/admin/login" {
		t.Fatalf("logout = %d %q", status, headers.Get("Location"))
	}
	status, _, headers = env.get(t, "/admin/")
	if status != http.StatusSeeOther || headers.Get("Location") != "/admin/login" {
		t.Fatalf("after logout /admin/ = %d %q", status, headers.Get("Location"))
	}
}

func TestIMAPIssueFlow(t *testing.T) {
	env := setupAdmin(t, "https://mail.example.ts.net")
	csrf := env.login(t)

	valid := url.Values{
		"csrf_token": {csrf},
		"name":       {"Muse"},
		"host":       {"imap.mail.me.com"},
		"port":       {"993"},
		"username":   {"me@example.com"},
		"password":   {"app-specific-password"},
	}

	// CSRF なしは拒否。
	noCSRF := cloneValues(valid)
	noCSRF.Del("csrf_token")
	status, _, _ := env.postForm(t, "/admin/imap", noCSRF, nil)
	if status != http.StatusForbidden {
		t.Fatalf("imap post without csrf = %d", status)
	}

	// 接続テスト失敗時は保存しない。
	env.mail.testErr = context.DeadlineExceeded
	status, body, _ := env.postForm(t, "/admin/imap", valid, nil)
	if status != http.StatusBadRequest || !strings.Contains(body, "接続テストに失敗") {
		t.Fatalf("failed connection test = %d", status)
	}
	if info, _ := env.creds.Info(); info != nil {
		t.Fatalf("credential saved despite failed test")
	}
	env.mail.testErr = nil

	// 成功時は一度だけトークンを表示する。
	status, body, _ = env.postForm(t, "/admin/imap", valid, nil)
	if status != http.StatusOK || !strings.Contains(body, "Bearer を発行しました") {
		t.Fatalf("issue bearer status = %d body=%s", status, body)
	}
	m := regexp.MustCompile(`id="issued-token">([^<]+)<`).FindStringSubmatch(body)
	if len(m) != 2 || !strings.HasPrefix(m[1], "mcp_") {
		t.Fatalf("issued token not found in page")
	}
	firstToken := m[1]
	if strings.Contains(body, "app-specific-password") {
		t.Errorf("token page leaks imap password")
	}
	cfg, err := env.creds.Authenticate(firstToken)
	if err != nil {
		t.Fatalf("Authenticate(issued token) error = %v", err)
	}
	if cfg.Host != "imap.mail.me.com" || cfg.Port != 993 || cfg.Username != "me@example.com" || cfg.Password != "app-specific-password" {
		t.Fatalf("decrypted cfg = %+v", cfg)
	}
	row, err := env.store.GetMCPCredential()
	if err != nil || row == nil {
		t.Fatalf("GetMCPCredential() = %v, %v", row, err)
	}
	if strings.Contains(string(row.Ciphertext), "app-specific-password") || string(row.TokenHash) == firstToken {
		t.Errorf("credential row stores plaintext secrets")
	}
	status, body, _ = env.get(t, "/admin/")
	if status != http.StatusOK || strings.Contains(body, firstToken) {
		t.Errorf("dashboard should not contain bearer plaintext (status=%d)", status)
	}
	if !strings.Contains(body, "imap.mail.me.com") {
		t.Errorf("dashboard lacks imap summary")
	}

	// 再発行で旧トークンが無効になり、以前の無効化が表示される。
	status, body, _ = env.postForm(t, "/admin/imap", valid, nil)
	if status != http.StatusOK || !strings.Contains(body, "以前の Bearer は無効になりました") {
		t.Fatalf("reissue page = %d", status)
	}
	if _, err := env.creds.Authenticate(firstToken); err == nil {
		t.Fatalf("old token remains valid")
	}
}

func cloneValues(v url.Values) url.Values {
	out := make(url.Values, len(v))
	for k, list := range v {
		out[k] = append([]string(nil), list...)
	}
	return out
}

func mailFormValues(csrf, action string) url.Values {
	return url.Values{
		"csrf_token":              {csrf},
		"action":                  {action},
		"default_mailbox":         {"Archive"},
		"max_body_chars":          {"500"},
		"names":                   {"山田\n佐藤"},
		"redact_emails":           {"1"},
		"redact_phones":           {"1"},
		"redact_secrets":          {"1"},
		"redact_header_addresses": {"1"},
		"rule_label":              {"X", ""},
		"rule_pattern":            {"foo", ""},
		"rule_enabled":            {"1", "1"},
		"allowlist":               {"taro@example\\.com"},
		"preview_input":           {"山田 taro@example.com foo hanako@example.com 090-1234-5678 password=secret123"},
	}
}

var previewOutputRe = regexp.MustCompile(`(?s)<pre id="preview-output">(.*?)</pre>`)

func TestMailSettingsPreviewAndSave(t *testing.T) {
	env := setupAdmin(t, "https://mail.example.ts.net")
	csrf := env.login(t)

	status, body, _ := env.get(t, "/admin/mail")
	if status != http.StatusOK || !strings.Contains(body, "50000") || !strings.Contains(body, "INBOX") {
		t.Fatalf("mail page defaults = %d", status)
	}

	vals := mailFormValues(csrf, "preview")
	status, body, _ = env.postForm(t, "/admin/mail", vals, nil)
	if status != http.StatusOK || !strings.Contains(body, "プレビュー") {
		t.Fatalf("preview status = %d", status)
	}
	m := previewOutputRe.FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("preview output not found")
	}
	preview := m[1]
	for _, want := range []string{"[REDACTED:NAME]", "[REDACTED:EMAIL]", "[REDACTED:X]", "[REDACTED:PHONE]", "password=[REDACTED:SECRET]", "taro@example.com"} {
		if !strings.Contains(preview, want) {
			t.Errorf("preview output missing %q: %s", want, preview)
		}
	}
	for _, leaked := range []string{"hanako@example.com", "090-1234-5678", "secret123"} {
		if strings.Contains(preview, leaked) {
			t.Errorf("preview output leaked %q: %s", leaked, preview)
		}
	}
	// プレビューだけでは保存されない。
	if g, _ := settings.LoadGeneral(env.store); g.DefaultMailbox != "INBOX" {
		t.Errorf("preview saved general settings")
	}

	vals.Set("action", "save")
	status, _, headers := env.postForm(t, "/admin/mail", vals, nil)
	if status != http.StatusSeeOther || headers.Get("Location") != "/admin/mail?saved=1" {
		t.Fatalf("save status = %d location=%q", status, headers.Get("Location"))
	}
	g, err := settings.LoadGeneral(env.store)
	if err != nil || g.DefaultMailbox != "Archive" || g.MaxBodyChars != 500 {
		t.Fatalf("general after save = %+v, %v", g, err)
	}
	red, err := settings.LoadRedaction(env.store)
	if err != nil {
		t.Fatalf("LoadRedaction() error = %v", err)
	}
	if len(red.Names) != 2 || len(red.CustomRules) != 1 || red.CustomRules[0].Label != "X" || !red.RedactHeaderAddresses || len(red.Allowlist) != 1 {
		t.Fatalf("redaction after save = %+v", red)
	}

	// 不正な設定は保存されない。
	bad := cloneValues(vals)
	bad.Set("rule_pattern", "(")
	status, body, _ = env.postForm(t, "/admin/mail", bad, nil)
	if status != http.StatusBadRequest || !strings.Contains(body, "リダクション設定が不正") {
		t.Fatalf("invalid rule save = %d", status)
	}
	bad = cloneValues(vals)
	bad.Set("max_body_chars", "99")
	status, _, _ = env.postForm(t, "/admin/mail", bad, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("invalid max body chars save = %d", status)
	}
	red2, _ := settings.LoadRedaction(env.store)
	if len(red2.CustomRules) != 1 || red2.CustomRules[0].Pattern != "foo" {
		t.Errorf("invalid save overwrote previous config: %+v", red2)
	}
}

func TestPasswordChange(t *testing.T) {
	env := setupAdmin(t, "https://mail.example.ts.net")
	csrf := env.login(t)

	status, body, _ := env.postForm(t, "/admin/password", url.Values{
		"csrf_token":       {csrf},
		"current_password": {"wrong-password-123"},
		"new_password":     {"new-password-456"},
		"confirm_password": {"new-password-456"},
	}, nil)
	if status != http.StatusBadRequest || !strings.Contains(body, "現在のパスワードが違います") {
		t.Fatalf("wrong current password = %d", status)
	}
	status, body, _ = env.postForm(t, "/admin/password", url.Values{
		"csrf_token":       {csrf},
		"current_password": {testAdminPassword},
		"new_password":     {"new-password-456"},
		"confirm_password": {"different-password"},
	}, nil)
	if status != http.StatusBadRequest || !strings.Contains(body, "一致しません") {
		t.Fatalf("mismatch confirm = %d", status)
	}
	status, _, headers := env.postForm(t, "/admin/password", url.Values{
		"csrf_token":       {csrf},
		"current_password": {testAdminPassword},
		"new_password":     {"new-password-456"},
		"confirm_password": {"new-password-456"},
	}, nil)
	if status != http.StatusSeeOther || headers.Get("Location") != "/admin/login?password_changed=1" {
		t.Fatalf("password change = %d %q", status, headers.Get("Location"))
	}
	status, _, headers = env.get(t, "/admin/")
	if status != http.StatusSeeOther || headers.Get("Location") != "/admin/login" {
		t.Fatalf("session survived password change: %d", status)
	}
	status, _, _ = env.postForm(t, "/admin/login", url.Values{
		"username": {"admin"}, "password": {testAdminPassword},
	}, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("old password login = %d", status)
	}
	status, _, headers = env.postForm(t, "/admin/login", url.Values{
		"username": {"admin"}, "password": {"new-password-456"},
	}, nil)
	if status != http.StatusSeeOther || headers.Get("Location") != "/admin/" {
		t.Fatalf("new password login = %d", status)
	}
}

func TestPasskeyDisabledWithoutPublicURL(t *testing.T) {
	env := setupAdmin(t, "")
	status, body, _ := env.get(t, "/admin/login")
	if status != http.StatusOK || strings.Contains(body, "passkey-login-btn") {
		t.Fatalf("login page with passkey disabled = %d", status)
	}
	status, body, _ = env.postJSON(t, "/admin/passkey/login/begin", "", nil)
	if status != http.StatusServiceUnavailable || !strings.Contains(body, "APP_PUBLIC_URL") {
		t.Fatalf("passkey begin disabled = %d body=%s", status, body)
	}
	csrf := env.login(t)
	status, body, _ = env.get(t, "/admin/passkeys")
	if status != http.StatusOK || !strings.Contains(body, "APP_PUBLIC_URL") {
		t.Fatalf("passkeys page disabled notice = %d", status)
	}
	_ = csrf
}

func TestPasskeyRegistrationBeginAndDelete(t *testing.T) {
	env := setupAdmin(t, "https://mail.example.ts.net")
	csrf := env.login(t)

	status, body, _ := env.postJSON(t, "/admin/passkeys/register/begin", "", nil)
	if status != http.StatusForbidden {
		t.Fatalf("register begin without csrf = %d body=%s", status, body)
	}
	status, body, headers := env.postJSON(t, "/admin/passkeys/register/begin", "", map[string]string{"X-CSRF-Token": csrf})
	if status != http.StatusOK {
		t.Fatalf("register begin = %d body=%s", status, body)
	}
	var creation map[string]any
	if err := json.Unmarshal([]byte(body), &creation); err != nil {
		t.Fatalf("unmarshal creation options: %v", err)
	}
	pk, ok := creation["publicKey"].(map[string]any)
	if !ok || pk["challenge"] == "" || pk["challenge"] == nil {
		t.Fatalf("creation options lack publicKey.challenge: %s", body)
	}
	rp, _ := pk["rp"].(map[string]any)
	if rp["id"] != "mail.example.ts.net" {
		t.Errorf("rp.id = %v", rp["id"])
	}
	if !strings.Contains(headers.Get("Set-Cookie"), ceremonyCookie+"=") {
		t.Errorf("ceremony cookie not set: %q", headers.Get("Set-Cookie"))
	}
	// チャレンジなしの finish は拒否。
	status, _, _ = env.postJSON(t, "/admin/passkeys/register/finish", "{}", map[string]string{"X-CSRF-Token": csrf})
	if status != http.StatusBadRequest {
		t.Fatalf("finish without ceremony = %d", status)
	}

	// パスキー未登録ではログイン開始がエラーになる。
	status, body, _ = env.postJSON(t, "/admin/passkey/login/begin", "", nil)
	if status != http.StatusBadRequest || !strings.Contains(body, "登録されていません") {
		t.Fatalf("login begin without passkeys = %d body=%s", status, body)
	}

	// ダミー行を入れて一覧と削除を確認する。
	dummyID := []byte("dummy-credential-id")
	if err := env.store.SavePasskey(dummyID, "Test Passkey", []byte(`{"id":"ZHVtbXk="}`), time.Now().UTC()); err != nil {
		t.Fatalf("SavePasskey() error = %v", err)
	}
	status, body, _ = env.get(t, "/admin/passkeys")
	if status != http.StatusOK || !strings.Contains(body, "Test Passkey") {
		t.Fatalf("passkeys page lacks dummy passkey: %d", status)
	}
	status, _, headers = env.postForm(t, "/admin/passkeys/delete", url.Values{
		"csrf_token": {csrf},
		"id":         {encodeID(dummyID)},
	}, nil)
	if status != http.StatusSeeOther || headers.Get("Location") != "/admin/passkeys?deleted=1" {
		t.Fatalf("delete passkey = %d %q", status, headers.Get("Location"))
	}
	status, body, _ = env.get(t, "/admin/passkeys")
	if status != http.StatusOK || strings.Contains(body, "Test Passkey") {
		t.Errorf("passkey still listed after delete")
	}
}
