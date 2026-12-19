package app

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/nananek/imap-connector/internal/admin"
	"github.com/nananek/imap-connector/internal/config"
	"github.com/nananek/imap-connector/internal/credentials"
	"github.com/nananek/imap-connector/internal/mail"
	"github.com/nananek/imap-connector/internal/mcpserver"
	"github.com/nananek/imap-connector/internal/store"
)

type App struct {
	handler http.Handler
}

func New(cfg config.Config, st *store.Store, logger *slog.Logger) (*App, error) {
	if logger == nil {
		logger = slog.Default()
	}
	creds := credentials.New(st)
	mailService := mail.NewIMAPService()
	mcpServer := mcpserver.New(mailService, creds, st, logger)
	adminServer, err := admin.New(cfg, st, creds, mailService, logger)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpServer)
	mux.Handle("/admin/", adminServer.Handler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if err := st.Ping(ctx); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "unavailable"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/admin/", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})

	return &App{handler: securityHeaders(mux)}, nil
}

func (a *App) Handler() http.Handler {
	return a.handler
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		// Firefox は no-referrer だと同一オリジンのフォーム POST でも
		// Origin: null を送るため、CSRF 判定が壊れる。same-origin なら
		// 同一オリジンには Origin を渡し、クロスオリジンには Referer を出さない。
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/admin") || r.URL.Path == "/mcp" {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}
