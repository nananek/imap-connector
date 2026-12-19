package mail

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseMultipartMessage(t *testing.T) {
	plain := base64.StdEncoding.EncodeToString([]byte("本文のテキストです。\n二行目"))
	attachment := base64.StdEncoding.EncodeToString([]byte("PDFDATA"))
	raw := strings.Join([]string{
		"From: =?UTF-8?B?5bGx55Sw?= <taro@example.com>",
		"To: hanako@example.com",
		"Subject: =?UTF-8?B?5Lu25ZCN?=",
		"Date: Fri, 19 Dec 2026 18:29:00 +0900",
		"Message-ID: <abc@example.com>",
		"MIME-Version: 1.0",
		`Content-Type: multipart/mixed; boundary="b1"`,
		"",
		"--b1",
		`Content-Type: multipart/alternative; boundary="b2"`,
		"",
		"--b2",
		"Content-Type: text/plain; charset=UTF-8",
		"Content-Transfer-Encoding: base64",
		"",
		plain,
		"--b2",
		"Content-Type: text/html; charset=UTF-8",
		"",
		"<p>HTML 本文</p>",
		"--b2--",
		"--b1",
		"Content-Type: application/pdf; name=\"report.pdf\"",
		`Content-Disposition: attachment; filename="report.pdf"`,
		"Content-Transfer-Encoding: base64",
		"",
		attachment,
		"--b1--",
		"",
	}, "\r\n")

	parsed, err := parseMessage([]byte(raw), parseOptions{collectAttachments: true})
	if err != nil {
		t.Fatalf("parseMessage() error = %v", err)
	}
	if parsed.Subject != "件名" {
		t.Errorf("Subject = %q", parsed.Subject)
	}
	if len(parsed.From) != 1 || parsed.From[0].Name != "山田" || parsed.From[0].Address != "taro@example.com" {
		t.Errorf("From = %+v", parsed.From)
	}
	if len(parsed.To) != 1 || parsed.To[0].Address != "hanako@example.com" {
		t.Errorf("To = %+v", parsed.To)
	}
	if parsed.MessageID != "<abc@example.com>" {
		t.Errorf("MessageID = %q", parsed.MessageID)
	}
	if parsed.Date == nil || parsed.Date.Year() != 2026 {
		t.Errorf("Date = %v", parsed.Date)
	}
	if parsed.TextBody != "本文のテキストです。\n二行目" {
		t.Errorf("TextBody = %q", parsed.TextBody)
	}
	if len(parsed.Attachments) != 1 || parsed.Attachments[0].Filename != "report.pdf" || parsed.Attachments[0].ContentType != "application/pdf" || parsed.Attachments[0].Size != int64(len("PDFDATA")) {
		t.Errorf("Attachments = %+v", parsed.Attachments)
	}
}

func TestParseHTMLOnlyMessage(t *testing.T) {
	raw := strings.Join([]string{
		"From: Alice <alice@example.com>",
		"To: bob@example.com",
		"Subject: HTML",
		"MIME-Version: 1.0",
		"Content-Type: text/html; charset=UTF-8",
		"",
		"<html><head><style>p{color:red}</style><script>alert(1)</script></head><body><p>こんにちは<br>世界</p></body></html>",
	}, "\r\n")
	parsed, err := parseMessage([]byte(raw), parseOptions{})
	if err != nil {
		t.Fatalf("parseMessage() error = %v", err)
	}
	if !strings.Contains(parsed.TextBody, "こんにちは") || !strings.Contains(parsed.TextBody, "世界") {
		t.Errorf("TextBody = %q", parsed.TextBody)
	}
	if strings.Contains(parsed.TextBody, "alert") || strings.Contains(parsed.TextBody, "color:red") {
		t.Errorf("script/style leaked into TextBody: %q", parsed.TextBody)
	}
}

func TestParseTruncatedPartialMessage(t *testing.T) {
	raw := strings.Join([]string{
		"From: Alice <alice@example.com>",
		"Subject: Partial",
		"MIME-Version: 1.0",
		`Content-Type: multipart/mixed; boundary="b1"`,
		"",
		"--b1",
		"Content-Type: text/plain; charset=UTF-8",
		"Content-Transfer-Encoding: base64",
		"",
		"aGVsbG8gd29ybGQ=",
	}, "\r\n")
	partial := raw[:len(raw)-5]
	parsed, err := parseMessage([]byte(partial), parseOptions{})
	if err != nil {
		t.Fatalf("parseMessage() error = %v", err)
	}
	if parsed.Subject != "Partial" || len(parsed.From) != 1 || parsed.From[0].Address != "alice@example.com" {
		t.Errorf("parsed headers = %+v", parsed)
	}
}

func TestValidateHelpers(t *testing.T) {
	if err := ValidateMailbox("INBOX"); err != nil {
		t.Errorf("ValidateMailbox(INBOX) = %v", err)
	}
	for _, bad := range []string{"", "foo(bar", "bad\nname"} {
		if err := ValidateMailbox(bad); err == nil {
			t.Errorf("ValidateMailbox(%q) = nil, want error", bad)
		}
	}
	if _, err := ValidateUID(0); err == nil {
		t.Errorf("ValidateUID(0) = nil")
	}
	if uid, err := ValidateUID(42); err != nil || uid != 42 {
		t.Errorf("ValidateUID(42) = %d, %v", uid, err)
	}
	if err := ValidateLimit(101); err == nil {
		t.Errorf("ValidateLimit(101) = nil")
	}
	if err := (Config{Host: "imap.example.com", Port: 0, Username: "u", Password: "p"}).Validate(); err == nil {
		t.Errorf("Config with port 0 validated")
	}
}
