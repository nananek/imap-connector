package admin

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nananek/imap-connector/internal/credentials"
	"github.com/nananek/imap-connector/internal/mail"
	"github.com/nananek/imap-connector/internal/redact"
	"github.com/nananek/imap-connector/internal/settings"
	"github.com/nananek/imap-connector/internal/store"
)

type dashboardData struct {
	baseData
	IMAPConfigured bool
	Info           *credentials.Info
	PasskeyCount   int
	General        settings.General
}

func (a *Admin) handleDashboard(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.Admin, base baseData) {
	base.Title = "概要"
	base.Active = "dashboard"
	info, err := a.creds.Info()
	if err != nil {
		a.logger.Error("load mcp credential info failed", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	passkeys, err := a.store.ListPasskeys()
	if err != nil {
		a.logger.Error("list passkeys failed", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	general, err := settings.LoadGeneral(a.store)
	if err != nil {
		a.logger.Error("load general settings failed", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	a.render(w, http.StatusOK, "dashboard", dashboardData{
		baseData:       base,
		IMAPConfigured: info != nil,
		Info:           info,
		PasskeyCount:   len(passkeys),
		General:        general,
	})
}

type imapData struct {
	baseData
	Error        string
	Name         string
	Host         string
	Port         int
	Username     string
	HasExisting  bool
	ExistingInfo *credentials.Info
}

func (a *Admin) imapFormDefaults(base baseData) imapData {
	data := imapData{
		baseData: base,
		Name:     "Muse",
		Host:     "imap.mail.me.com",
		Port:     993,
	}
	if info, err := a.creds.Info(); err == nil && info != nil {
		data.Name = info.Name
		data.Host = info.Host
		data.Port = info.Port
		data.Username = info.Username
		data.HasExisting = true
		data.ExistingInfo = info
	}
	return data
}

func (a *Admin) handleIMAPPage(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.Admin, base baseData) {
	base.Title = "IMAP と Bearer"
	base.Active = "imap"
	a.render(w, http.StatusOK, "imap", a.imapFormDefaults(base))
}

type tokenIssuedData struct {
	baseData
	Token               string
	Name                string
	Host                string
	Port                int
	Username            string
	PreviousInvalidated bool
}

func (a *Admin) handleIMAPPost(w http.ResponseWriter, r *http.Request, sess *store.Session, _ *store.Admin, base baseData) {
	base.Title = "IMAP と Bearer"
	base.Active = "imap"
	if !a.checkFormCSRF(r, sess) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	host := strings.TrimSpace(r.PostFormValue("host"))
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	port, portErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("port")))
	data := imapData{
		baseData: base,
		Name:     name,
		Host:     host,
		Port:     port,
		Username: username,
	}
	if oldInfo, err := a.creds.Info(); err == nil && oldInfo != nil {
		data.HasExisting = true
		data.ExistingInfo = oldInfo
	}
	renderErr := func(status int, msg string) {
		data.Error = msg
		a.render(w, status, "imap", data)
	}
	if portErr != nil {
		data.Port = 993
		renderErr(http.StatusBadRequest, "ポート番号は整数で入力してください。")
		return
	}
	cfg := mail.Config{Host: host, Port: port, Username: username, Password: password}.Normalized()
	if err := cfg.Validate(); err != nil {
		renderErr(http.StatusBadRequest, "入力内容を確認してください: "+err.Error())
		return
	}
	if name == "" {
		name = "Muse"
	}
	if len([]rune(name)) > 64 || strings.ContainsAny(name, "\r\n\x00") {
		renderErr(http.StatusBadRequest, "トークン名は 64 文字以内で入力してください。")
		return
	}
	oldInfo, _ := a.creds.Info()

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	if err := a.mail.TestConnection(ctx, cfg); err != nil {
		a.logger.Warn("imap connection test failed", "error", err)
		renderErr(http.StatusBadRequest, "IMAP への接続テストに失敗しました: "+err.Error())
		return
	}
	token, err := a.creds.Issue(name, cfg)
	if err != nil {
		a.logger.Error("issue mcp credential failed", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	A := base
	A.Title = "Bearer を発行しました"
	a.render(w, http.StatusOK, "token_issued", tokenIssuedData{
		baseData:            A,
		Token:               token,
		Name:                name,
		Host:                cfg.Host,
		Port:                cfg.Port,
		Username:            cfg.Username,
		PreviousInvalidated: oldInfo != nil,
	})
}

type ruleFormView struct {
	Label   string
	Pattern string
	Enabled bool
}

type mailData struct {
	baseData
	Error                 string
	Saved                 bool
	DefaultMailbox        string
	MaxBodyChars          int
	NamesText             string
	RedactEmails          bool
	RedactPhones          bool
	RedactSecrets         bool
	RedactHeaderAddresses bool
	Rules                 []ruleFormView
	AllowlistText         string
	PreviewInput          string
	PreviewOutput         string
	PreviewDone           bool
}

func formChecked(r *http.Request, key string) bool {
	vals, ok := r.PostForm[key]
	return ok && len(vals) > 0 && vals[len(vals)-1] != ""
}

func getAt(values []string, i int) string {
	if i < 0 || i >= len(values) {
		return ""
	}
	return values[i]
}

func maxInt(values ...int) int {
	m := 0
	for _, v := range values {
		if v > m {
			m = v
		}
	}
	return m
}

func (a *Admin) handleMailPage(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.Admin, base baseData) {
	base.Title = "取得とリダクション"
	base.Active = "mail"
	general, err := settings.LoadGeneral(a.store)
	if err != nil {
		a.logger.Error("load general settings failed", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	cfg, err := settings.LoadRedaction(a.store)
	if err != nil {
		a.logger.Error("load redaction settings failed", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	data := mailData{
		baseData:              base,
		Saved:                 r.URL.Query().Get("saved") == "1",
		DefaultMailbox:        general.DefaultMailbox,
		MaxBodyChars:          general.MaxBodyChars,
		NamesText:             strings.Join(cfg.Names, "\n"),
		RedactEmails:          cfg.RedactEmails,
		RedactPhones:          cfg.RedactPhones,
		RedactSecrets:         cfg.RedactSecrets,
		RedactHeaderAddresses: cfg.RedactHeaderAddresses,
		AllowlistText:         strings.Join(cfg.Allowlist, "\n"),
		PreviewInput:          "例: 山田太郎 <taro@example.com> 090-1234-5678 password=secret",
	}
	for _, rule := range cfg.CustomRules {
		data.Rules = append(data.Rules, ruleFormView{Label: rule.Label, Pattern: rule.Pattern, Enabled: rule.Enabled})
	}
	data.Rules = append(data.Rules, ruleFormView{Enabled: true})
	a.render(w, http.StatusOK, "mail", data)
}

func parseMailForm(r *http.Request) (mailData, settings.General, redact.Config, error) {
	var data mailData
	var maxErr error
	maxChars, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("max_body_chars")))
	if err != nil {
		maxErr = errors.New("本文の最大文字数は整数で入力してください。")
	}
	data.DefaultMailbox = strings.TrimSpace(r.PostFormValue("default_mailbox"))
	data.MaxBodyChars = maxChars
	data.NamesText = r.PostFormValue("names")
	data.AllowlistText = r.PostFormValue("allowlist")
	data.RedactEmails = formChecked(r, "redact_emails")
	data.RedactPhones = formChecked(r, "redact_phones")
	data.RedactSecrets = formChecked(r, "redact_secrets")
	data.RedactHeaderAddresses = formChecked(r, "redact_header_addresses")
	data.PreviewInput = r.PostFormValue("preview_input")

	labels := r.PostForm["rule_label"]
	patterns := r.PostForm["rule_pattern"]
	enableds := r.PostForm["rule_enabled"]
	n := maxInt(len(labels), len(patterns), len(enableds))
	custom := make([]redact.CustomRule, 0, n)
	for i := 0; i < n; i++ {
		label := strings.TrimSpace(getAt(labels, i))
		pattern := strings.TrimSpace(getAt(patterns, i))
		enabled := getAt(enableds, i) != "0"
		if label == "" && pattern == "" {
			continue
		}
		custom = append(custom, redact.CustomRule{Label: label, Pattern: pattern, Enabled: enabled})
		data.Rules = append(data.Rules, ruleFormView{Label: label, Pattern: pattern, Enabled: enabled})
	}
	data.Rules = append(data.Rules, ruleFormView{Enabled: true})

	general := settings.General{DefaultMailbox: data.DefaultMailbox, MaxBodyChars: maxChars}
	cfg := redact.Config{
		Names:                 splitLines(data.NamesText),
		RedactEmails:          data.RedactEmails,
		RedactPhones:          data.RedactPhones,
		RedactSecrets:         data.RedactSecrets,
		RedactHeaderAddresses: data.RedactHeaderAddresses,
		CustomRules:           custom,
		Allowlist:             splitLines(data.AllowlistText),
	}
	return data, general, cfg, maxErr
}

func (a *Admin) handleMailPost(w http.ResponseWriter, r *http.Request, sess *store.Session, _ *store.Admin, base baseData) {
	base.Title = "取得とリダクション"
	base.Active = "mail"
	if !a.checkFormCSRF(r, sess) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	data, general, cfg, parseErr := parseMailForm(r)
	data.baseData = base
	renderErr := func(status int, msg string) {
		data.Error = msg
		a.render(w, status, "mail", data)
	}
	if parseErr != nil {
		renderErr(http.StatusBadRequest, parseErr.Error())
		return
	}
	if err := general.Validate(); err != nil {
		renderErr(http.StatusBadRequest, "取得設定が不正です: "+err.Error())
		return
	}
	engine, err := redact.New(cfg)
	if err != nil {
		renderErr(http.StatusBadRequest, "リダクション設定が不正です: "+err.Error())
		return
	}
	data.PreviewOutput = engine.Redact(data.PreviewInput)
	data.PreviewDone = true

	switch r.PostFormValue("action") {
	case "preview":
		a.render(w, http.StatusOK, "mail", data)
		return
	default:
		now := a.now().UTC()
		if err := settings.SaveGeneral(a.store, general, now); err != nil {
			a.logger.Error("save general settings failed", "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		if err := settings.SaveRedaction(a.store, cfg, now); err != nil {
			a.logger.Error("save redaction settings failed", "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		a.redirect(w, r, "/admin/mail?saved=1")
	}
}
