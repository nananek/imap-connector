package config

import (
	"bufio"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Config は環境変数 (.env を含む) から読み込む設定。
type Config struct {
	ListenAddr        string
	DBPath            string
	AdminUser         string
	AdminPasswordHash string
	PublicURL         string
	CookieSecure      bool
}

// Load は .env があれば読み込み、環境変数から設定を組み立てる。
func Load() (Config, error) {
	if err := loadDotEnv(".env"); err != nil {
		return Config{}, err
	}

	cfg := Config{
		ListenAddr:        envOr("APP_LISTEN_ADDR", "127.0.0.1:8080"),
		DBPath:            envOr("APP_DB_PATH", "./data/imap-connector.db"),
		AdminUser:         envOr("APP_ADMIN_USER", "admin"),
		AdminPasswordHash: strings.TrimSpace(os.Getenv("APP_ADMIN_PASSWORD_HASH")),
		PublicURL:         strings.TrimSpace(os.Getenv("APP_PUBLIC_URL")),
		CookieSecure:      true,
	}

	if raw := strings.TrimSpace(os.Getenv("APP_COOKIE_SECURE")); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("APP_COOKIE_SECURE must be true or false")
		}
		cfg.CookieSecure = v
	}

	if cfg.AdminUser == "" {
		return Config{}, errors.New("APP_ADMIN_USER must not be empty")
	}
	if cfg.DBPath == "" {
		return Config{}, errors.New("APP_DB_PATH must not be empty")
	}
	if cfg.PublicURL != "" {
		u, err := url.Parse(cfg.PublicURL)
		if err != nil {
			return Config{}, fmt.Errorf("APP_PUBLIC_URL is invalid: %w", err)
		}
		if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Hostname() == "" {
			return Config{}, errors.New("APP_PUBLIC_URL must be an absolute http(s) URL")
		}
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return Config{}, errors.New("APP_PUBLIC_URL must not contain a path, query, or fragment")
		}
		cfg.PublicURL = u.Scheme + "://" + u.Host
	}

	return cfg, nil
}

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}

// loadDotEnv は .env を読み込み、まだ環境変数に無いキーだけを設定する。
// 値はログやエラーメッセージに出さない。
func loadDotEnv(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read .env: %w", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf(".env line %d: expected KEY=VALUE", lineNo)
		}
		key = strings.TrimSpace(key)
		if !validEnvKey(key) {
			return fmt.Errorf(".env line %d: invalid key name", lineNo)
		}
		if _, exists := os.LookupEnv(key); exists {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 {
			if strings.HasPrefix(value, "\"") && strings.HasSuffix(value, "\"") {
				unquoted, err := strconv.Unquote(value)
				if err != nil {
					return fmt.Errorf(".env line %d: invalid double-quoted value", lineNo)
				}
				value = unquoted
			} else if strings.HasPrefix(value, "'") && strings.HasSuffix(value, "'") {
				value = value[1 : len(value)-1]
			}
		}
		if err := os.Setenv(key, value); err != nil {
			return fmt.Errorf(".env line %d: setenv failed", lineNo)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read .env: %w", err)
	}
	return nil
}

func validEnvKey(key string) bool {
	if key == "" {
		return false
	}
	for i, r := range key {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r == '_':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}
