package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS admin_user (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	username TEXT NOT NULL,
	password_hash TEXT NOT NULL,
	user_handle BLOB NOT NULL,
	display_name TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
	id_hash BLOB PRIMARY KEY,
	csrf_token TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS passkeys (
	credential_id BLOB PRIMARY KEY,
	name TEXT NOT NULL,
	credential_json BLOB NOT NULL,
	created_at INTEGER NOT NULL,
	last_used_at INTEGER
);

CREATE TABLE IF NOT EXISTS mcp_credential (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	name TEXT NOT NULL,
	token_hash BLOB NOT NULL,
	salt BLOB NOT NULL,
	nonce BLOB NOT NULL,
	ciphertext BLOB NOT NULL,
	host TEXT NOT NULL,
	port INTEGER NOT NULL,
	username TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	last_used_at INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_mcp_credential_token_hash ON mcp_credential(token_hash);

CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);
`

var ErrNotFound = errors.New("record not found")

// Store は SQLite の永続化層。
type Store struct {
	db *sql.DB
}

// Open はデータベースを開き、スキーマを初期化する。
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("database path must not be empty")
	}
	if path != ":memory:" {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create data directory: %w", err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(1)
	for _, pragma := range []string{
		`PRAGMA busy_timeout = 5000`,
		`PRAGMA journal_mode = WAL`,
		`PRAGMA foreign_keys = ON`,
	} {
		if _, err := db.Exec(pragma); err != nil {
			db.Close()
			return nil, fmt.Errorf("configure database: %w", err)
		}
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate database: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// Admin は管理画面の管理者レコード。
type Admin struct {
	Username     string
	PasswordHash string
	UserHandle   []byte
	DisplayName  string
}

// GetAdmin は管理者を返す。未作成なら (nil, nil)。
func (s *Store) GetAdmin() (*Admin, error) {
	var a Admin
	err := s.db.QueryRow(
		`SELECT username, password_hash, user_handle, display_name FROM admin_user WHERE id = 1`,
	).Scan(&a.Username, &a.PasswordHash, &a.UserHandle, &a.DisplayName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query admin user: %w", err)
	}
	return &a, nil
}

// CreateAdmin は管理者を 1 件作成する。
func (s *Store) CreateAdmin(username, passwordHash string, now time.Time) error {
	if username == "" || passwordHash == "" {
		return errors.New("username and password hash are required")
	}
	handle := make([]byte, 32)
	if _, err := rand.Read(handle); err != nil {
		return fmt.Errorf("generate user handle: %w", err)
	}
	_, err := s.db.Exec(
		`INSERT INTO admin_user (id, username, password_hash, user_handle, display_name, created_at, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?)`,
		username, passwordHash, handle, username, now.Unix(), now.Unix(),
	)
	if err != nil {
		return fmt.Errorf("create admin user: %w", err)
	}
	return nil
}

// UpdateAdminPasswordAndDeleteSessions はパスワードハッシュを更新し、全セッションを削除する。
func (s *Store) UpdateAdminPasswordAndDeleteSessions(passwordHash string, now time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE admin_user SET password_hash = ?, updated_at = ? WHERE id = 1`, passwordHash, now.Unix())
	if err != nil {
		return fmt.Errorf("update admin password: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(`DELETE FROM sessions`); err != nil {
		return fmt.Errorf("delete sessions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit password update: %w", err)
	}
	return nil
}

// Session は管理画面のサーバー側セッション。
type Session struct {
	IDHash    []byte
	CSRFToken string
	CreatedAt time.Time
	ExpiresAt time.Time
}

func (s *Store) CreateSession(idHash []byte, csrfToken string, createdAt, expiresAt time.Time) error {
	_, err := s.db.Exec(
		`INSERT INTO sessions (id_hash, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		idHash, csrfToken, createdAt.Unix(), expiresAt.Unix(),
	)
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	return nil
}

// GetSession は有効なセッションを返す。期限切れ・不在なら (nil, nil)。
func (s *Store) GetSession(idHash []byte, now time.Time) (*Session, error) {
	var sess Session
	var created, expires int64
	err := s.db.QueryRow(
		`SELECT id_hash, csrf_token, created_at, expires_at FROM sessions WHERE id_hash = ?`,
		idHash,
	).Scan(&sess.IDHash, &sess.CSRFToken, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query session: %w", err)
	}
	if !time.Unix(expires, 0).After(now) {
		_ = s.DeleteSession(idHash)
		return nil, nil
	}
	sess.CreatedAt = time.Unix(created, 0).UTC()
	sess.ExpiresAt = time.Unix(expires, 0).UTC()
	return &sess, nil
}

func (s *Store) DeleteSession(idHash []byte) error {
	if _, err := s.db.Exec(`DELETE FROM sessions WHERE id_hash = ?`, idHash); err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}

func (s *Store) DeleteExpiredSessions(now time.Time) error {
	if _, err := s.db.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, now.Unix()); err != nil {
		return fmt.Errorf("delete expired sessions: %w", err)
	}
	return nil
}

// Passkey は登録済みの WebAuthn クレデンシャル。
type Passkey struct {
	ID             []byte
	Name           string
	CredentialJSON []byte
	CreatedAt      time.Time
	LastUsedAt     *time.Time
}

func (s *Store) ListPasskeys() ([]Passkey, error) {
	rows, err := s.db.Query(
		`SELECT credential_id, name, credential_json, created_at, last_used_at FROM passkeys ORDER BY created_at, credential_id`,
	)
	if err != nil {
		return nil, fmt.Errorf("list passkeys: %w", err)
	}
	defer rows.Close()
	return scanPasskeys(rows)
}

func (s *Store) GetPasskey(id []byte) (*Passkey, error) {
	row := s.db.QueryRow(
		`SELECT credential_id, name, credential_json, created_at, last_used_at FROM passkeys WHERE credential_id = ?`,
		id,
	)
	p, err := scanPasskey(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get passkey: %w", err)
	}
	return p, nil
}

func (s *Store) SavePasskey(id []byte, name string, credentialJSON []byte, now time.Time) error {
	_, err := s.db.Exec(
		`INSERT INTO passkeys (credential_id, name, credential_json, created_at) VALUES (?, ?, ?, ?)`,
		id, name, credentialJSON, now.Unix(),
	)
	if err != nil {
		return fmt.Errorf("save passkey: %w", err)
	}
	return nil
}

func (s *Store) UpdatePasskeyCredential(id []byte, credentialJSON []byte, now time.Time) error {
	res, err := s.db.Exec(
		`UPDATE passkeys SET credential_json = ?, last_used_at = ? WHERE credential_id = ?`,
		credentialJSON, now.Unix(), id,
	)
	if err != nil {
		return fmt.Errorf("update passkey: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeletePasskey(id []byte) error {
	if _, err := s.db.Exec(`DELETE FROM passkeys WHERE credential_id = ?`, id); err != nil {
		return fmt.Errorf("delete passkey: %w", err)
	}
	return nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanPasskey(sc scanner) (*Passkey, error) {
	var p Passkey
	var created int64
	var lastUsed sql.NullInt64
	if err := sc.Scan(&p.ID, &p.Name, &p.CredentialJSON, &created, &lastUsed); err != nil {
		return nil, err
	}
	p.CreatedAt = time.Unix(created, 0).UTC()
	if lastUsed.Valid {
		t := time.Unix(lastUsed.Int64, 0).UTC()
		p.LastUsedAt = &t
	}
	return &p, nil
}

func scanPasskeys(rows *sql.Rows) ([]Passkey, error) {
	var out []Passkey
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, fmt.Errorf("scan passkey: %w", err)
		}
		out = append(out, *p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate passkeys: %w", err)
	}
	return out, nil
}

// MCPCredential は Muse 用 Bearer のハッシュと、暗号化された IMAP 設定。
type MCPCredential struct {
	Name       string
	TokenHash  []byte
	Salt       []byte
	Nonce      []byte
	Ciphertext []byte
	Host       string
	Port       int
	Username   string
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

func (s *Store) SaveMCPCredential(c MCPCredential) error {
	_, err := s.db.Exec(
		`INSERT INTO mcp_credential
		 (id, name, token_hash, salt, nonce, ciphertext, host, port, username, created_at, last_used_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
		 ON CONFLICT(id) DO UPDATE SET
		   name = excluded.name,
		   token_hash = excluded.token_hash,
		   salt = excluded.salt,
		   nonce = excluded.nonce,
		   ciphertext = excluded.ciphertext,
		   host = excluded.host,
		   port = excluded.port,
		   username = excluded.username,
		   created_at = excluded.created_at,
		   last_used_at = NULL`,
		c.Name, c.TokenHash, c.Salt, c.Nonce, c.Ciphertext, c.Host, c.Port, c.Username, c.CreatedAt.Unix(),
	)
	if err != nil {
		return fmt.Errorf("save mcp credential: %w", err)
	}
	return nil
}

// GetMCPCredential は保存済みの MCP クレデンシャルを返す。未設定なら (nil, nil)。
func (s *Store) GetMCPCredential() (*MCPCredential, error) {
	var c MCPCredential
	var created int64
	var lastUsed sql.NullInt64
	err := s.db.QueryRow(
		`SELECT name, token_hash, salt, nonce, ciphertext, host, port, username, created_at, last_used_at
		 FROM mcp_credential WHERE id = 1`,
	).Scan(&c.Name, &c.TokenHash, &c.Salt, &c.Nonce, &c.Ciphertext, &c.Host, &c.Port, &c.Username, &created, &lastUsed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get mcp credential: %w", err)
	}
	c.CreatedAt = time.Unix(created, 0).UTC()
	if lastUsed.Valid {
		t := time.Unix(lastUsed.Int64, 0).UTC()
		c.LastUsedAt = &t
	}
	return &c, nil
}

// TouchMCPCredential は最終使用時刻を更新する。書き込みを抑えるため 1 分間隔に間引く。
func (s *Store) TouchMCPCredential(now time.Time) error {
	cutoff := now.Add(-time.Minute).Unix()
	_, err := s.db.Exec(
		`UPDATE mcp_credential SET last_used_at = ?
		 WHERE id = 1 AND (last_used_at IS NULL OR last_used_at < ?)`,
		now.Unix(), cutoff,
	)
	if err != nil {
		return fmt.Errorf("touch mcp credential: %w", err)
	}
	return nil
}

func (s *Store) GetSetting(key string) (string, bool, error) {
	var value string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("get setting %q: %w", key, err)
	}
	return value, true, nil
}

func (s *Store) SetSetting(key, value string, now time.Time) error {
	_, err := s.db.Exec(
		`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, now.Unix(),
	)
	if err != nil {
		return fmt.Errorf("set setting %q: %w", key, err)
	}
	return nil
}
