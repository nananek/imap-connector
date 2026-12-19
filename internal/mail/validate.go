package mail

import (
	"errors"
	"math"
	"regexp"
	"strings"
)

var mailboxRe = regexp.MustCompile("^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~:@ -]+$")

// ValidateMailbox は IMAP メールボックス名を検証する。
func ValidateMailbox(mailbox string) error {
	if mailbox == "" || len(mailbox) > 255 || !mailboxRe.MatchString(mailbox) {
		return errors.New("mailbox contains disallowed characters or is empty")
	}
	return nil
}

// ValidateUID はツールから渡された UID を検証する。
func ValidateUID(uid int) (uint32, error) {
	if uid <= 0 || uint64(uid) > math.MaxUint32 {
		return 0, errors.New("uid must be a positive 32-bit integer")
	}
	return uint32(uid), nil
}

// ValidateLimit は検索件数の上限を検証する。
func ValidateLimit(limit int) error {
	if limit < 1 || limit > 100 {
		return errors.New("limit must be between 1 and 100")
	}
	return nil
}

// Normalized は前後の空白を除いた設定のコピーを返す。パスワードは変更しない。
func (c Config) Normalized() Config {
	c.Host = strings.TrimSpace(c.Host)
	c.Username = strings.TrimSpace(c.Username)
	return c
}

// ValidateConfig は IMAP 接続設定を検証する。
func (c Config) Validate() error {
	c = c.Normalized()
	if c.Host == "" || len(c.Host) > 253 {
		return errors.New("IMAP host is required")
	}
	if strings.ContainsAny(c.Host, " \t\r\n/\\") {
		return errors.New("IMAP host contains disallowed characters")
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("IMAP port must be between 1 and 65535")
	}
	if c.Username == "" || len(c.Username) > 320 || hasControl(c.Username) {
		return errors.New("IMAP username is required and must not contain control characters")
	}
	if c.Password == "" || len(c.Password) > 4096 || strings.ContainsRune(c.Password, 0) {
		return errors.New("IMAP password is required")
	}
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
