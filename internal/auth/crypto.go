package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

const (
	bearerPrefix       = "mcp_"
	bearerRandomBytes  = 32
	sealSaltBytes      = 16
	sealNonceBytes     = 12
	derivedKeyBytes    = 32
	imapConfigHKDFInfo = "imap-connector/v1/imap-config"
)

var (
	ErrInvalidBearer = errors.New("invalid bearer token")
	ErrDecryptFailed = errors.New("could not decrypt imap configuration")
)

// GenerateBearerToken は Muse 用 Bearer トークンと、その SHA-256 ハッシュを返す。
// 平文は呼び出し元で一度だけ表示し、DB にはハッシュだけを保存する。
func GenerateBearerToken() (token string, hash []byte, err error) {
	buf := make([]byte, bearerRandomBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", nil, fmt.Errorf("generate bearer token: %w", err)
	}
	token = bearerPrefix + base64.RawURLEncoding.EncodeToString(buf)
	return token, HashSecret(token), nil
}

// SealIMAPConfig は平文の IMAP 設定を Bearer 由来鍵で暗号化する。
// aad にはホスト名・ポート・ユーザー名などのメタデータを渡し、改ざんを検出できるようにする。
func SealIMAPConfig(token string, plaintext, aad []byte) (salt, nonce, ciphertext []byte, err error) {
	if token == "" || len(plaintext) == 0 {
		return nil, nil, nil, ErrInvalidBearer
	}
	salt = make([]byte, sealSaltBytes)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, nil, nil, fmt.Errorf("generate salt: %w", err)
	}
	key, err := deriveKey(token, salt)
	if err != nil {
		return nil, nil, nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create gcm: %w", err)
	}
	nonce = make([]byte, sealNonceBytes)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, nil, fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext = gcm.Seal(nil, nonce, plaintext, aad)
	return salt, nonce, ciphertext, nil
}

// OpenIMAPConfig は Bearer 由来鍵で暗号文を復号する。鍵やメタデータが違えば失敗する。
func OpenIMAPConfig(token string, salt, nonce, ciphertext, aad []byte) ([]byte, error) {
	if token == "" || len(salt) != sealSaltBytes || len(nonce) != sealNonceBytes || len(ciphertext) == 0 {
		return nil, ErrDecryptFailed
	}
	key, err := deriveKey(token, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

func deriveKey(token string, salt []byte) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, []byte(token), salt, imapConfigHKDFInfo, derivedKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	return key, nil
}

// BearerFromHeader は Authorization ヘッダーから Bearer トークンを取り出す。
func BearerFromHeader(header string) (string, bool) {
	if header == "" {
		return "", false
	}
	sep := -1
	for i := 0; i < len(header); i++ {
		if header[i] == ' ' {
			sep = i
			break
		}
	}
	if sep <= 0 {
		return "", false
	}
	scheme := header[:sep]
	if !equalFoldASCII(scheme, "bearer") {
		return "", false
	}
	rest := header[sep+1:]
	if rest == "" || rest[0] == ' ' || rest[0] == '\t' || containsSpace(rest) {
		return "", false
	}
	return rest, true
}

func containsSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n' {
			return true
		}
	}
	return false
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
