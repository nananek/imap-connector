package admin

import (
	"bytes"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/nananek/imap-connector/internal/auth"
	"github.com/nananek/imap-connector/internal/config"
	"github.com/nananek/imap-connector/internal/credentials"
	"github.com/nananek/imap-connector/internal/mail"
	"github.com/nananek/imap-connector/internal/store"
)

const (
	sessionCookie  = "imap_admin_session"
	ceremonyCookie = "imap_webauthn_ceremony"
	sessionTTL     = 12 * time.Hour
	ceremonyTTL    = 5 * time.Minute
	maxRequestBody = 1 << 20
)

//go:embed templates/*.html static/*
var assets embed.FS

type baseData struct {
	Title          string
	CSRFToken      string
	Username       string
	Active         string
	PublicURL      string
	PasskeyEnabled bool
}

// Admin は /admin 以下の管理画面ハンドラー。
type Admin struct {
	cfg       config.Config
	store     *store.Store
	creds     *credentials.Service
	mail      mail.Service
	logger    *slog.Logger
	now       func() time.Time
	templates map[string]*template.Template
	static    http.Handler
	mux       *http.ServeMux
	wa        *webauthn.WebAuthn
	origin    string
	rpID      string
	ceremony  *ceremonyStore
	limiter   *loginLimiter
}

func New(cfg config.Config, st *store.Store, creds *credentials.Service, mailService mail.Service, logger *slog.Logger) (*Admin, error) {
	if logger == nil {
		logger = slog.Default()
	}
	a := &Admin{
		cfg:      cfg,
		store:    st,
		creds:    creds,
		mail:     mailService,
		logger:   logger,
		now:      time.Now,
		ceremony: newCeremonyStore(),
		limiter:  newLoginLimiter(),
	}
	templates, err := parseTemplates()
	if err != nil {
		return nil, err
	}
	a.templates = templates

	staticFS, err := fs.Sub(assets, "static")
	if err != nil {
		return nil, fmt.Errorf("prepare static assets: %w", err)
	}
	a.static = http.FileServer(http.FS(staticFS))

	if cfg.PublicURL != "" {
		u, err := url.Parse(cfg.PublicURL)
		if err != nil || u.Hostname() == "" {
			return nil, errors.New("APP_PUBLIC_URL is invalid")
		}
		origin := canonicalOrigin(cfg.PublicURL)
		if origin == "" {
			return nil, errors.New("APP_PUBLIC_URL is invalid")
		}
		a.origin = origin
		a.rpID = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		wa, err := webauthn.New(&webauthn.Config{
			RPID:                  a.rpID,
			RPDisplayName:         "imap-connector",
			RPOrigins:             []string{a.origin},
			AttestationPreference: protocol.PreferNoAttestation,
			AuthenticatorSelection: protocol.AuthenticatorSelection{
				ResidentKey:      protocol.ResidentKeyRequirementPreferred,
				UserVerification: protocol.VerificationRequired,
			},
		})
		if err != nil {
			return nil, fmt.Errorf("configure webauthn: %w", err)
		}
		a.wa = wa
	}

	a.mux = http.NewServeMux()
	a.mux.Handle("GET /admin/static/", http.StripPrefix("/admin/static/", a.static))
	a.mux.HandleFunc("GET /admin/login", a.handleLoginPage)
	a.mux.HandleFunc("POST /admin/login", a.handlePasswordLogin)
	a.mux.HandleFunc("POST /admin/logout", a.protectedPage(a.handleLogout))

	a.mux.HandleFunc("POST /admin/passkey/login/begin", a.handlePasskeyLoginBegin)
	a.mux.HandleFunc("POST /admin/passkey/login/finish", a.handlePasskeyLoginFinish)

	a.mux.HandleFunc("GET /admin/{$}", a.protectedPage(a.handleDashboard))
	a.mux.HandleFunc("GET /admin/imap", a.protectedPage(a.handleIMAPPage))
	a.mux.HandleFunc("POST /admin/imap", a.protectedPage(a.handleIMAPPost))
	a.mux.HandleFunc("GET /admin/mail", a.protectedPage(a.handleMailPage))
	a.mux.HandleFunc("POST /admin/mail", a.protectedPage(a.handleMailPost))
	a.mux.HandleFunc("GET /admin/passkeys", a.protectedPage(a.handlePasskeysPage))
	a.mux.HandleFunc("POST /admin/passkeys/register/begin", a.protectedAPI(a.handlePasskeyRegisterBegin))
	a.mux.HandleFunc("POST /admin/passkeys/register/finish", a.protectedAPI(a.handlePasskeyRegisterFinish))
	a.mux.HandleFunc("POST /admin/passkeys/delete", a.protectedPage(a.handlePasskeyDelete))
	a.mux.HandleFunc("GET /admin/password", a.protectedPage(a.handlePasswordPage))
	a.mux.HandleFunc("POST /admin/password", a.protectedPage(a.handlePasswordPost))

	return a, nil
}

// Handler は管理画面の HTTP ハンドラーを返す。
func (a *Admin) Handler() http.Handler {
	return a.mux
}

type sessionHandler func(http.ResponseWriter, *http.Request, *store.Session, *store.Admin, baseData)

func (a *Admin) protectedPage(next sessionHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
		sess, _ := a.currentSession(r)
		if sess == nil {
			http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
			return
		}
		adminUser, err := a.store.GetAdmin()
		if err != nil || adminUser == nil {
			a.logger.Error("load admin user failed", "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		base := a.baseData(sess, adminUser)
		next(w, r, sess, adminUser, base)
	}
}

type apiHandler func(http.ResponseWriter, *http.Request, *store.Session, *store.Admin)

func (a *Admin) protectedAPI(next apiHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
		sess, _ := a.currentSession(r)
		if sess == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		token := r.Header.Get("X-CSRF-Token")
		if !auth.ConstantTimeEqual([]byte(token), []byte(sess.CSRFToken)) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid csrf token"})
			return
		}
		adminUser, err := a.store.GetAdmin()
		if err != nil || adminUser == nil {
			a.logger.Error("load admin user failed", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		next(w, r, sess, adminUser)
	}
}

func (a *Admin) currentSession(r *http.Request) (*store.Session, string) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || cookie.Value == "" {
		return nil, ""
	}
	sess, err := a.store.GetSession(auth.HashSecret(cookie.Value), a.now().UTC())
	if err != nil {
		a.logger.Error("load session failed", "error", err)
		return nil, ""
	}
	if sess == nil {
		return nil, ""
	}
	return sess, cookie.Value
}

func (a *Admin) baseData(sess *store.Session, adminUser *store.Admin) baseData {
	return baseData{
		CSRFToken:      sess.CSRFToken,
		Username:       adminUser.Username,
		PublicURL:      a.cfg.PublicURL,
		PasskeyEnabled: a.wa != nil,
	}
}

func (a *Admin) startSession(w http.ResponseWriter, r *http.Request) error {
	rawID, err := auth.GenerateSecret(32)
	if err != nil {
		return err
	}
	csrf, err := auth.GenerateSecret(32)
	if err != nil {
		return err
	}
	now := a.now().UTC()
	expires := now.Add(sessionTTL)
	if err := a.store.DeleteExpiredSessions(now); err != nil {
		return err
	}
	if err := a.store.CreateSession(auth.HashSecret(rawID), csrf, now, expires); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    rawID,
		Path:     "/admin",
		HttpOnly: true,
		Secure:   a.cfg.CookieSecure,
		SameSite: http.SameSiteStrictMode,
		Expires:  expires,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	return nil
}

func (a *Admin) endSession(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookie); err == nil && cookie.Value != "" {
		_ = a.store.DeleteSession(auth.HashSecret(cookie.Value))
	}
	a.clearCookie(w, sessionCookie)
}

func (a *Admin) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/admin",
		HttpOnly: true,
		Secure:   a.cfg.CookieSecure,
		SameSite: http.SameSiteStrictMode,
		Expires:  time.Unix(1, 0),
		MaxAge:   -1,
	})
}

func (a *Admin) checkFormCSRF(r *http.Request, sess *store.Session) bool {
	if err := r.ParseForm(); err != nil {
		return false
	}
	return auth.ConstantTimeEqual([]byte(r.PostFormValue("csrf_token")), []byte(sess.CSRFToken))
}

func (a *Admin) sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	got := canonicalOrigin(origin)
	if a.origin != "" {
		if got == a.origin {
			return true
		}
		a.logger.Warn("rejected cross-origin request",
			"origin", clipForLog(origin),
			"expected_origin", a.origin,
			"host", clipForLog(r.Host),
			"referer", clipForLog(r.Header.Get("Referer")),
			"path", r.URL.Path,
		)
		return false
	}
	if got == "" {
		return false
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
}

// canonicalOrigin は Origin 比較用に scheme と host を正規化する。
// 大文字小文字、末尾ドット、http/https の既定ポートを吸収する。
func canonicalOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}

func clipForLog(s string) string {
	const maxLen = 200
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

func (a *Admin) render(w http.ResponseWriter, status int, page string, data any) {
	t, ok := a.templates[page]
	if !ok {
		a.logger.Error("unknown template", "page", page)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", data); err != nil {
		a.logger.Error("render template failed", "page", page, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (a *Admin) redirect(w http.ResponseWriter, r *http.Request, location string) {
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func parseTemplates() (map[string]*template.Template, error) {
	pages := []string{"login", "dashboard", "imap", "token_issued", "mail", "passkeys", "password"}
	layout, err := assets.ReadFile("templates/layout.html")
	if err != nil {
		return nil, fmt.Errorf("read layout template: %w", err)
	}
	funcs := template.FuncMap{
		"fmtTime": func(t time.Time) string {
			return t.Local().Format("2006-01-02 15:04")
		},
		"fmtTimePtr": func(t *time.Time) string {
			if t == nil {
				return "—"
			}
			return t.Local().Format("2006-01-02 15:04")
		},
	}
	out := make(map[string]*template.Template, len(pages))
	for _, page := range pages {
		content, err := assets.ReadFile("templates/" + page + ".html")
		if err != nil {
			return nil, fmt.Errorf("read %s template: %w", page, err)
		}
		t, err := template.New("layout").Funcs(funcs).Parse(string(layout))
		if err != nil {
			return nil, fmt.Errorf("parse layout template: %w", err)
		}
		if _, err := t.Parse(string(content)); err != nil {
			return nil, fmt.Errorf("parse %s template: %w", page, err)
		}
		out[page] = t
	}
	return out, nil
}

func splitLines(s string) []string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func encodeID(id []byte) string {
	return base64.RawURLEncoding.EncodeToString(id)
}

func decodeID(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}
