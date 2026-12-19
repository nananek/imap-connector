package auth

import (
	"bytes"
	"strings"
	"testing"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	hash, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatalf("HashPassword() error = %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected hash format: %q", hash)
	}
	if err := ValidatePasswordHash(hash); err != nil {
		t.Fatalf("ValidatePasswordHash() error = %v", err)
	}
	ok, err := VerifyPassword("correct horse battery", hash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword() = %v, %v", ok, err)
	}
	if ok, _ := VerifyPassword("wrong password!!", hash); ok {
		t.Fatalf("VerifyPassword() accepted wrong password")
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatalf("HashPassword() accepted short password")
	}
	if err := ValidatePasswordHash("not-a-hash"); err == nil {
		t.Fatalf("ValidatePasswordHash() accepted invalid hash")
	}
}

func TestBearerTokenAndSeal(t *testing.T) {
	token, hash, err := GenerateBearerToken()
	if err != nil {
		t.Fatalf("GenerateBearerToken() error = %v", err)
	}
	if !strings.HasPrefix(token, "mcp_") || len(token) < 40 {
		t.Fatalf("unexpected token format: %q", token)
	}
	if !bytes.Equal(hash, HashSecret(token)) {
		t.Fatalf("hash does not match token")
	}
	plaintext := []byte(`{"host":"imap.example.com","port":993,"username":"me","password":"secret"}`)
	aad := []byte("metadata")
	salt, nonce, ciphertext, err := SealIMAPConfig(token, plaintext, aad)
	if err != nil {
		t.Fatalf("SealIMAPConfig() error = %v", err)
	}
	if bytes.Contains(ciphertext, []byte("secret")) {
		t.Fatalf("ciphertext contains plaintext")
	}
	got, err := OpenIMAPConfig(token, salt, nonce, ciphertext, aad)
	if err != nil {
		t.Fatalf("OpenIMAPConfig() error = %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypted plaintext mismatch")
	}
	if _, err := OpenIMAPConfig(token, salt, nonce, ciphertext, []byte("other")); err == nil {
		t.Fatalf("OpenIMAPConfig() accepted wrong AAD")
	}
	otherToken, _, _ := GenerateBearerToken()
	if _, err := OpenIMAPConfig(otherToken, salt, nonce, ciphertext, aad); err == nil {
		t.Fatalf("OpenIMAPConfig() accepted wrong token")
	}
	badCipher := append([]byte(nil), ciphertext...)
	badCipher[0] ^= 0xff
	if _, err := OpenIMAPConfig(token, salt, nonce, badCipher, aad); err == nil {
		t.Fatalf("OpenIMAPConfig() accepted tampered ciphertext")
	}
}

func TestBearerFromHeader(t *testing.T) {
	valid := map[string]string{
		"Bearer mcp_abc": "mcp_abc",
		"bearer mcp_abc": "mcp_abc",
		"BEARER mcp_abc": "mcp_abc",
	}
	for header, want := range valid {
		got, ok := BearerFromHeader(header)
		if !ok || got != want {
			t.Errorf("BearerFromHeader(%q) = %q, %v", header, got, ok)
		}
	}
	for _, header := range []string{"", "Bearer", "Bearer ", "Bearer  abc", "Basic abc", "Bearer a b", "Bearer\tabc"} {
		if got, ok := BearerFromHeader(header); ok {
			t.Errorf("BearerFromHeader(%q) accepted: %q", header, got)
		}
	}
}
