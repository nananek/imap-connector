package credentials

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nananek/imap-connector/internal/auth"
	"github.com/nananek/imap-connector/internal/mail"
	"github.com/nananek/imap-connector/internal/store"
)

var (
	ErrUnauthorized  = errors.New("unauthorized")
	ErrDecryptFailed = errors.New("could not decrypt imap configuration")
)

const maxNameRunes = 64

// Service は Muse 用 Bearer と暗号化された IMAP 設定を管理する。
type Service struct {
	store *store.Store
	now   func() time.Time
}

func New(st *store.Store) *Service {
	return &Service{store: st, now: time.Now}
}

// Info は保存済み IMAP 設定のメタデータ (暗号文は含まない)。
type Info struct {
	Name       string
	Host       string
	Port       int
	Username   string
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// Issue は新しい Bearer を発行し、IMAP 設定を Bearer 由来鍵で暗号化して保存する。
// 既存の Bearer は無効になる。返り値の平文トークンはこの瞬間だけ保持し、DB には保存しない。
func (s *Service) Issue(name string, cfg mail.Config) (string, error) {
	cfg = cfg.Normalized()
	if err := cfg.Validate(); err != nil {
		return "", err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Muse"
	}
	if len([]rune(name)) > maxNameRunes || strings.ContainsAny(name, "\r\n\x00") {
		return "", fmt.Errorf("token name must be %d characters or fewer", maxNameRunes)
	}

	plaintext, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("encode imap config: %w", err)
	}
	aad, err := metadataAAD(cfg.Host, cfg.Port, cfg.Username)
	if err != nil {
		return "", err
	}
	token, tokenHash, err := auth.GenerateBearerToken()
	if err != nil {
		return "", err
	}
	salt, nonce, ciphertext, err := auth.SealIMAPConfig(token, plaintext, aad)
	if err != nil {
		return "", err
	}
	now := s.now().UTC()
	row := store.MCPCredential{
		Name:       name,
		TokenHash:  tokenHash,
		Salt:       salt,
		Nonce:      nonce,
		Ciphertext: ciphertext,
		Host:       cfg.Host,
		Port:       cfg.Port,
		Username:   cfg.Username,
		CreatedAt:  now,
	}
	if err := s.store.SaveMCPCredential(row); err != nil {
		return "", err
	}
	return token, nil
}

// Authenticate は Bearer を検証し、そのリクエスト内だけで IMAP 設定を復号して返す。
// トークン不一致は ErrUnauthorized、ハッシュ一致後の復号失敗は ErrDecryptFailed。
func (s *Service) Authenticate(token string) (*mail.Config, error) {
	if token == "" {
		return nil, ErrUnauthorized
	}
	row, err := s.store.GetMCPCredential()
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, ErrUnauthorized
	}
	if !auth.ConstantTimeEqual(auth.HashSecret(token), row.TokenHash) {
		return nil, ErrUnauthorized
	}
	aad, err := metadataAAD(row.Host, row.Port, row.Username)
	if err != nil {
		return nil, err
	}
	plaintext, err := auth.OpenIMAPConfig(token, row.Salt, row.Nonce, row.Ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecryptFailed, auth.ErrDecryptFailed)
	}
	var cfg mail.Config
	if err := json.Unmarshal(plaintext, &cfg); err != nil {
		return nil, ErrDecryptFailed
	}
	cfg = cfg.Normalized()
	if cfg.Host != row.Host || cfg.Port != row.Port || cfg.Username != row.Username {
		return nil, ErrDecryptFailed
	}
	if err := cfg.Validate(); err != nil {
		return nil, ErrDecryptFailed
	}
	_ = s.store.TouchMCPCredential(s.now().UTC())
	return &cfg, nil
}

// Info は保存済みクレデンシャルのメタデータを返す。未設定なら (nil, nil)。
func (s *Service) Info() (*Info, error) {
	row, err := s.store.GetMCPCredential()
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, nil
	}
	return &Info{
		Name:       row.Name,
		Host:       row.Host,
		Port:       row.Port,
		Username:   row.Username,
		CreatedAt:  row.CreatedAt,
		LastUsedAt: row.LastUsedAt,
	}, nil
}

func metadataAAD(host string, port int, username string) ([]byte, error) {
	meta := struct {
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Username string `json:"username"`
	}{Host: host, Port: port, Username: username}
	aad, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("encode imap metadata: %w", err)
	}
	return aad, nil
}
