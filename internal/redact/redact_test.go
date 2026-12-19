package redact

import (
	"strings"
	"testing"
)

func TestDefaultRedaction(t *testing.T) {
	engine, err := New(DefaultConfig())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	input := "連絡先は taro@example.com、090-1234-5678、password=secret123、Bearer abcdefghijklmnop です。"
	got := engine.Redact(input)
	for _, leaked := range []string{"taro@example.com", "090-1234-5678", "secret123", "abcdefghijklmnop"} {
		if strings.Contains(got, leaked) {
			t.Errorf("redacted text still contains %q: %s", leaked, got)
		}
	}
	for _, want := range []string{"[REDACTED:EMAIL]", "[REDACTED:PHONE]", "[REDACTED:SECRET]", "password=[REDACTED:SECRET]", "Bearer [REDACTED:SECRET]"} {
		if !strings.Contains(got, want) {
			t.Errorf("redacted text missing %q: %s", want, got)
		}
	}
}

func TestNamesAllowlistAndNoDoubleRedaction(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RedactEmails = false
	cfg.RedactPhones = false
	cfg.RedactSecrets = false
	cfg.Names = []string{"Taro", "山田", "Redacted"}
	cfg.CustomRules = []CustomRule{
		{Label: "X", Pattern: "foo", Enabled: true},
	}
	cfg.Allowlist = []string{`taro@example\.com`}
	engine, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	got := engine.Redact("TAROさん (taro@example.com) と 山田さん、foo")
	want := "[REDACTED:NAME]さん (taro@example.com) と [REDACTED:NAME]さん、[REDACTED:X]"
	if got != want {
		t.Fatalf("Redact() = %q, want %q", got, want)
	}

	// 置換結果に含まれる "REDACTED" へ名前辞書が再適用されないこと。
	got = engine.Redact("foo")
	if got != "[REDACTED:X]" {
		t.Fatalf("double redaction happened: %q", got)
	}
}

func TestAllowlistAdjacentSpans(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RedactEmails = false
	cfg.RedactPhones = false
	cfg.RedactSecrets = false
	cfg.CustomRules = []CustomRule{{Label: "PAIR", Pattern: "bb", Enabled: true}}
	cfg.Allowlist = []string{"aa", "bb"}
	engine, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if got := engine.Redact("aabb"); got != "aabb" {
		t.Fatalf("Redact() = %q, want aabb", got)
	}

	cfg.Allowlist = []string{"aa"}
	cfg.CustomRules = []CustomRule{{Label: "PAIR", Pattern: "aabb", Enabled: true}}
	engine, err = New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if got := engine.Redact("aabb"); got != "aabb" {
		t.Fatalf("overlapping allowlist should protect match, got %q", got)
	}
}

func TestDisabledCustomRule(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RedactEmails = false
	cfg.RedactPhones = false
	cfg.RedactSecrets = false
	cfg.CustomRules = []CustomRule{{Label: "OFF", Pattern: "secret", Enabled: false}}
	engine, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if got := engine.Redact("secret"); got != "secret" {
		t.Fatalf("disabled rule applied: %q", got)
	}
}

func TestValidation(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
	}{
		{"bad regex", Config{CustomRules: []CustomRule{{Label: "X", Pattern: "(", Enabled: true}}}},
		{"bad label", Config{CustomRules: []CustomRule{{Label: "bad label", Pattern: "x", Enabled: true}}}},
		{"empty match custom", Config{CustomRules: []CustomRule{{Label: "X", Pattern: "a*", Enabled: true}}}},
		{"bad allowlist", Config{Allowlist: []string{"("}}},
		{"empty match allowlist", Config{Allowlist: []string{"x*"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("Validate() = nil, want error")
			}
		})
	}
}

func TestRedactAddress(t *testing.T) {
	cfg := DefaultConfig()
	engine, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if got := engine.RedactAddress("taro@example.com"); got != "taro@example.com" {
		t.Fatalf("header address should be kept by default, got %q", got)
	}
	cfg.RedactHeaderAddresses = true
	engine, err = New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if got := engine.RedactAddress("taro@example.com"); got != "[REDACTED:EMAIL]" {
		t.Fatalf("RedactAddress() = %q", got)
	}
}

func TestPhoneVariants(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RedactEmails = false
	cfg.RedactSecrets = false
	cfg.Names = nil
	engine, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	for _, input := range []string{
		"03-1234-5678",
		"0120-123-456",
		"+81 90 1234 5678",
		"+819012345678",
		"09012345678",
	} {
		got := engine.Redact("tel: " + input + ".")
		if strings.Contains(got, input) || !strings.Contains(got, "[REDACTED:PHONE]") {
			t.Errorf("phone %q not redacted correctly: %q", input, got)
		}
		if strings.Count(got, "[REDACTED:PHONE]") != 1 {
			t.Errorf("phone %q replaced multiple times: %q", input, got)
		}
	}
}
