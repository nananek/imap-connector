package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/nananek/imap-connector/internal/auth"
	"github.com/nananek/imap-connector/internal/store"
)

type loginData struct {
	baseData
	HasPasskeys bool
	Error       string
	Notice      string
}

func (a *Admin) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if sess, _ := a.currentSession(r); sess != nil {
		a.redirect(w, r, "/admin/")
		return
	}
	passkeys, err := a.store.ListPasskeys()
	if err != nil {
		a.logger.Error("list passkeys failed", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	data := loginData{
		baseData: baseData{
			Title:          "ログイン",
			PublicURL:      a.cfg.PublicURL,
			PasskeyEnabled: a.wa != nil,
		},
		HasPasskeys: len(passkeys) > 0,
	}
	if r.URL.Query().Get("password_changed") == "1" {
		data.Notice = "パスワードを変更しました。新しいパスワードでログインしてください。"
	}
	a.render(w, http.StatusOK, "login", data)
}

func (a *Admin) handlePasswordLogin(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(r) {
		http.Error(w, "cross-origin request is not allowed", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	now := a.now().UTC()
	renderError := func(status int, message string) {
		passkeys, _ := a.store.ListPasskeys()
		a.render(w, status, "login", loginData{
			baseData: baseData{
				Title:          "ログイン",
				PublicURL:      a.cfg.PublicURL,
				PasskeyEnabled: a.wa != nil,
			},
			HasPasskeys: len(passkeys) > 0,
			Error:       message,
		})
	}

	adminUser, err := a.store.GetAdmin()
	if err != nil || adminUser == nil {
		a.logger.Error("load admin user failed", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	wait, ok := a.limiter.Begin(now)
	if !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(wait.Seconds())+1))
		renderError(http.StatusTooManyRequests, "試行回数が多すぎます。しばらく待ってから再度お試しください。")
		return
	}

	username := r.PostFormValue("username")
	password := r.PostFormValue("password")
	passwordOK, verifyErr := auth.VerifyPassword(password, adminUser.PasswordHash)
	usernameOK := auth.ConstantTimeEqual([]byte(username), []byte(adminUser.Username))
	if verifyErr != nil || !passwordOK || !usernameOK {
		a.limiter.End(now, false)
		renderError(http.StatusUnauthorized, "ユーザー名またはパスワードが違います。")
		return
	}
	a.limiter.End(now, true)
	if err := a.startSession(w, r); err != nil {
		a.logger.Error("create session failed", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	a.redirect(w, r, "/admin/")
}

func (a *Admin) handleLogout(w http.ResponseWriter, r *http.Request, sess *store.Session, _ *store.Admin, _ baseData) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.checkFormCSRF(r, sess) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	a.endSession(w, r)
	a.redirect(w, r, "/admin/login")
}

type passwordData struct {
	baseData
	Error string
}

func (a *Admin) handlePasswordPage(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.Admin, base baseData) {
	base.Title = "管理パスワード"
	base.Active = "password"
	a.render(w, http.StatusOK, "password", passwordData{baseData: base})
}

func (a *Admin) handlePasswordPost(w http.ResponseWriter, r *http.Request, sess *store.Session, adminUser *store.Admin, base baseData) {
	base.Title = "管理パスワード"
	base.Active = "password"
	renderErr := func(status int, msg string) {
		a.render(w, status, "password", passwordData{baseData: base, Error: msg})
	}
	if !a.checkFormCSRF(r, sess) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	current := r.PostFormValue("current_password")
	newPassword := r.PostFormValue("new_password")
	confirm := r.PostFormValue("confirm_password")

	ok, err := auth.VerifyPassword(current, adminUser.PasswordHash)
	if err != nil || !ok {
		renderErr(http.StatusBadRequest, "現在のパスワードが違います。")
		return
	}
	if newPassword != confirm {
		renderErr(http.StatusBadRequest, "新しいパスワードと確認入力が一致しません。")
		return
	}
	if same, _ := auth.VerifyPassword(newPassword, adminUser.PasswordHash); same {
		renderErr(http.StatusBadRequest, "新しいパスワードが現在のパスワードと同じです。")
		return
	}
	newHash, err := auth.HashPassword(newPassword)
	if err != nil {
		renderErr(http.StatusBadRequest, err.Error())
		return
	}
	if err := a.store.UpdateAdminPasswordAndDeleteSessions(newHash, a.now().UTC()); err != nil {
		a.logger.Error("update admin password failed", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	a.clearCookie(w, sessionCookie)
	a.redirect(w, r, "/admin/login?password_changed=1")
}

type webAuthnUser struct {
	id          []byte
	name        string
	displayName string
	creds       []webauthn.Credential
}

func (u *webAuthnUser) WebAuthnID() []byte                         { return u.id }
func (u *webAuthnUser) WebAuthnName() string                       { return u.name }
func (u *webAuthnUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (a *Admin) loadWebAuthnUser() (*webAuthnUser, *store.Admin, error) {
	adminUser, err := a.store.GetAdmin()
	if err != nil {
		return nil, nil, err
	}
	if adminUser == nil {
		return nil, nil, errors.New("admin user is not initialized")
	}
	rows, err := a.store.ListPasskeys()
	if err != nil {
		return nil, nil, err
	}
	u := &webAuthnUser{
		id:          adminUser.UserHandle,
		name:        adminUser.Username,
		displayName: adminUser.DisplayName,
		creds:       make([]webauthn.Credential, 0, len(rows)),
	}
	for _, row := range rows {
		var cred webauthn.Credential
		if err := json.Unmarshal(row.CredentialJSON, &cred); err != nil {
			return nil, nil, fmt.Errorf("decode passkey credential: %w", err)
		}
		u.creds = append(u.creds, cred)
	}
	return u, adminUser, nil
}

func (a *Admin) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request is not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	if a.wa == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "passkey is disabled; set APP_PUBLIC_URL"})
		return
	}
	user, _, err := a.loadWebAuthnUser()
	if err != nil {
		a.logger.Error("load webauthn user failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if len(user.creds) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "パスキーが登録されていません。"})
		return
	}
	assertion, session, err := a.wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		a.logger.Warn("begin passkey login failed", "error", err)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "パスキー認証を開始できませんでした。"})
		return
	}
	if err := a.putCeremony(w, session); err != nil {
		a.logger.Error("store ceremony failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

func (a *Admin) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request is not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	if a.wa == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "passkey is disabled; set APP_PUBLIC_URL"})
		return
	}
	session, ok := a.takeCeremony(w, r)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "認証チャレンジが無効または期限切れです。もう一度お試しください。"})
		return
	}
	user, _, err := a.loadWebAuthnUser()
	if err != nil {
		a.logger.Error("load webauthn user failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	credential, err := a.wa.FinishLogin(user, session, r)
	if err != nil {
		a.logger.Warn("passkey login failed", "error", err)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "パスキー認証に失敗しました。"})
		return
	}
	if credential != nil {
		if raw, err := json.Marshal(credential); err == nil {
			if err := a.store.UpdatePasskeyCredential(credential.ID, raw, a.now().UTC()); err != nil && !errors.Is(err, store.ErrNotFound) {
				a.logger.Error("update passkey failed", "error", err)
			}
		}
	}
	clearCeremonyCookie(a, w)
	if err := a.startSession(w, r); err != nil {
		a.logger.Error("create session failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": "/admin/"})
}

func (a *Admin) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.Admin) {
	if a.wa == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "passkey is disabled; set APP_PUBLIC_URL"})
		return
	}
	user, _, err := a.loadWebAuthnUser()
	if err != nil {
		a.logger.Error("load webauthn user failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	exclusions := make([]protocol.CredentialDescriptor, 0, len(user.creds))
	for _, cred := range user.creds {
		exclusions = append(exclusions, cred.Descriptor())
	}
	creation, session, err := a.wa.BeginRegistration(user, webauthn.WithExclusions(exclusions))
	if err != nil {
		a.logger.Warn("begin passkey registration failed", "error", err)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "パスキー登録を開始できませんでした。"})
		return
	}
	if err := a.putCeremony(w, session); err != nil {
		a.logger.Error("store ceremony failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, creation)
}

func (a *Admin) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.Admin) {
	if a.wa == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "passkey is disabled; set APP_PUBLIC_URL"})
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		name = "Passkey"
	}
	if len([]rune(name)) > 64 || strings.ContainsAny(name, "\r\n\x00") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "パスキー名は 64 文字以内で入力してください。"})
		return
	}
	session, ok := a.takeCeremony(w, r)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "登録チャレンジが無効または期限切れです。もう一度お試しください。"})
		return
	}
	user, _, err := a.loadWebAuthnUser()
	if err != nil {
		a.logger.Error("load webauthn user failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	credential, err := a.wa.FinishRegistration(user, session, r)
	if err != nil {
		a.logger.Warn("passkey registration failed", "error", err)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "パスキーの登録に失敗しました。"})
		return
	}
	raw, err := json.Marshal(credential)
	if err != nil {
		a.logger.Error("encode passkey credential failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if err := a.store.SavePasskey(credential.ID, name, raw, a.now().UTC()); err != nil {
		a.logger.Error("save passkey failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	clearCeremonyCookie(a, w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": "/admin/passkeys?registered=1"})
}

type passkeyView struct {
	ID         string
	Name       string
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

type passkeysData struct {
	baseData
	Passkeys   []passkeyView
	Error      string
	Notice     string
	WebAuthnOK bool
}

func (a *Admin) handlePasskeysPage(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.Admin, base baseData) {
	base.Title = "パスキー"
	base.Active = "passkeys"
	rows, err := a.store.ListPasskeys()
	if err != nil {
		a.logger.Error("list passkeys failed", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	data := passkeysData{baseData: base, Passkeys: make([]passkeyView, 0, len(rows)), WebAuthnOK: a.wa != nil}
	for _, row := range rows {
		data.Passkeys = append(data.Passkeys, passkeyView{
			ID:         encodeID(row.ID),
			Name:       row.Name,
			CreatedAt:  row.CreatedAt,
			LastUsedAt: row.LastUsedAt,
		})
	}
	switch r.URL.Query().Get("deleted") {
	case "1":
		data.Notice = "パスキーを削除しました。"
	}
	switch r.URL.Query().Get("registered") {
	case "1":
		data.Notice = "パスキーを登録しました。"
	}
	a.render(w, http.StatusOK, "passkeys", data)
}

func (a *Admin) handlePasskeyDelete(w http.ResponseWriter, r *http.Request, sess *store.Session, _ *store.Admin, _ baseData) {
	if !a.checkFormCSRF(r, sess) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	id, err := decodeID(r.PostFormValue("id"))
	if err != nil || len(id) == 0 {
		http.Error(w, "invalid passkey id", http.StatusBadRequest)
		return
	}
	if err := a.store.DeletePasskey(id); err != nil {
		a.logger.Error("delete passkey failed", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	a.redirect(w, r, "/admin/passkeys?deleted=1")
}

type ceremonyEntry struct {
	data    webauthn.SessionData
	expires time.Time
}

type ceremonyStore struct {
	mu sync.Mutex
	m  map[string]ceremonyEntry
}

func newCeremonyStore() *ceremonyStore {
	return &ceremonyStore{m: make(map[string]ceremonyEntry)}
}

func (c *ceremonyStore) Put(id string, data webauthn.SessionData, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range c.m {
		if !v.expires.After(now) {
			delete(c.m, k)
		}
	}
	c.m[id] = ceremonyEntry{data: data, expires: now.Add(ceremonyTTL)}
}

func (c *ceremonyStore) Take(id string, now time.Time) (webauthn.SessionData, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.m[id]
	delete(c.m, id)
	if !ok || !entry.expires.After(now) {
		return webauthn.SessionData{}, false
	}
	return entry.data, true
}

func (a *Admin) putCeremony(w http.ResponseWriter, data *webauthn.SessionData) error {
	id, err := auth.GenerateSecret(32)
	if err != nil {
		return err
	}
	now := a.now().UTC()
	a.ceremony.Put(id, *data, now)
	http.SetCookie(w, &http.Cookie{
		Name:     ceremonyCookie,
		Value:    id,
		Path:     "/admin",
		HttpOnly: true,
		Secure:   a.cfg.CookieSecure,
		SameSite: http.SameSiteStrictMode,
		Expires:  now.Add(ceremonyTTL),
		MaxAge:   int(ceremonyTTL.Seconds()),
	})
	return nil
}

func (a *Admin) takeCeremony(w http.ResponseWriter, r *http.Request) (webauthn.SessionData, bool) {
	cookie, err := r.Cookie(ceremonyCookie)
	if err != nil || cookie.Value == "" {
		return webauthn.SessionData{}, false
	}
	clearCeremonyCookie(a, w)
	return a.ceremony.Take(cookie.Value, a.now().UTC())
}

func clearCeremonyCookie(a *Admin, w http.ResponseWriter) {
	a.clearCookie(w, ceremonyCookie)
}

const maxLoginAttempts = 5

type loginLimiter struct {
	mu       sync.Mutex
	failures int
	used     int
	inFlight int
	blocked  time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{}
}

func (l *loginLimiter) Begin(now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.blocked.IsZero() && !l.blocked.After(now) {
		l.blocked = time.Time{}
		l.used = maxLoginAttempts - 1
	}
	if l.blocked.After(now) {
		return l.blocked.Sub(now), false
	}
	if l.used+l.inFlight >= maxLoginAttempts {
		return time.Second, false
	}
	l.inFlight++
	return 0, true
}

func (l *loginLimiter) End(now time.Time, success bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inFlight > 0 {
		l.inFlight--
	}
	if success {
		if !l.blocked.After(now) {
			l.failures = 0
			l.used = 0
			l.blocked = time.Time{}
		}
		return
	}
	l.failures++
	l.used++
	if l.used >= maxLoginAttempts {
		shift := l.failures - maxLoginAttempts
		if shift < 0 {
			shift = 0
		}
		if shift > 4 {
			shift = 4
		}
		d := 30 * time.Second << shift
		if d > 5*time.Minute {
			d = 5 * time.Minute
		}
		l.blocked = now.Add(d)
	}
}
