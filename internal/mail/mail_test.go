package mail

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
)

type literalReader struct {
	data []byte
	r    *bytes.Reader
}

func newLiteral(data []byte) *literalReader {
	return &literalReader{data: data, r: bytes.NewReader(data)}
}

func (l *literalReader) Read(p []byte) (int, error) { return l.r.Read(p) }
func (l *literalReader) Size() int64                { return int64(len(l.data)) }

func generateTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startTestIMAP(t *testing.T, user *imapmemserver.User) (string, int) {
	t.Helper()
	memServer := imapmemserver.New()
	memServer.AddUser(user)
	server := imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return memServer.NewSession(), nil, nil
		},
		InsecureAuth: true,
		Caps: imap.CapSet{
			imap.CapIMAP4rev1: {},
			imap.CapIMAP4rev2: {},
		},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{generateTestCert(t)}})
	go func() { _ = server.Serve(tlsLn) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = ln.Close()
	})
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort() error = %v", err)
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func TestIMAPServiceIntegration(t *testing.T) {
	user := imapmemserver.NewUser("user", "pass")
	if err := user.Create("INBOX", nil); err != nil {
		t.Fatalf("Create INBOX: %v", err)
	}
	if err := user.Create("Archive", nil); err != nil {
		t.Fatalf("Create Archive: %v", err)
	}
	msg1 := strings.Join([]string{
		"From: Alice <alice@example.com>",
		"To: user@example.com",
		"Subject: First mail",
		"Date: Fri, 19 Dec 2026 10:00:00 +0900",
		"Message-ID: <first@example.com>",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"",
		"hello apple world",
	}, "\r\n")
	msg2 := strings.Join([]string{
		"From: Bob <bob@example.com>",
		"To: user@example.com",
		"Subject: Second mail",
		"Date: Sat, 20 Dec 2026 10:00:00 +0900",
		"Message-ID: <second@example.com>",
		"MIME-Version: 1.0",
		`Content-Type: multipart/mixed; boundary="b"`,
		"",
		"--b",
		"Content-Type: text/plain; charset=UTF-8",
		"",
		"banana body",
		"--b",
		`Content-Type: text/plain; name="note.txt"`,
		`Content-Disposition: attachment; filename="note.txt"`,
		"",
		"attached text",
		"--b--",
		"",
	}, "\r\n")
	seen := &imap.AppendOptions{Flags: []imap.Flag{imap.FlagSeen}, Time: time.Now()}
	if _, err := user.Append("INBOX", newLiteral([]byte(msg1)), seen); err != nil {
		t.Fatalf("append msg1: %v", err)
	}
	if _, err := user.Append("INBOX", newLiteral([]byte(msg2)), &imap.AppendOptions{}); err != nil {
		t.Fatalf("append msg2: %v", err)
	}

	host, port := startTestIMAP(t, user)
	svc := NewIMAPService()
	svc.tlsConfig = &tls.Config{InsecureSkipVerify: true} // テスト用の自己署名証明書
	cfg := Config{Host: host, Port: port, Username: "user", Password: "pass"}
	ctx := context.Background()

	if err := svc.TestConnection(ctx, cfg); err != nil {
		t.Fatalf("TestConnection() error = %v", err)
	}
	badCfg := cfg
	badCfg.Password = "wrong"
	if err := svc.TestConnection(ctx, badCfg); err == nil {
		t.Fatalf("TestConnection() accepted wrong password")
	}

	boxes, err := svc.ListMailboxes(ctx, cfg)
	if err != nil {
		t.Fatalf("ListMailboxes() error = %v", err)
	}
	foundInbox, foundArchive := false, false
	for _, m := range boxes {
		switch m.Name {
		case "INBOX":
			foundInbox = true
			if m.Delimiter != "/" {
				t.Errorf("INBOX delimiter = %q", m.Delimiter)
			}
		case "Archive":
			foundArchive = true
		}
	}
	if !foundInbox || !foundArchive {
		t.Fatalf("ListMailboxes() = %+v", boxes)
	}

	all, err := svc.Search(ctx, cfg, SearchOptions{Mailbox: "INBOX", Limit: 20})
	if err != nil {
		t.Fatalf("Search() error = %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("Search() returned %d results, want 2: %+v", len(all), all)
	}
	if all[0].Subject != "Second mail" || all[1].Subject != "First mail" {
		t.Errorf("results not newest-first: %+v", all)
	}
	if all[0].IsSeen || !all[1].IsSeen {
		t.Errorf("unexpected seen flags: %+v", all)
	}
	if !all[0].HasAttachments || all[1].HasAttachments {
		t.Errorf("unexpected has_attachments flags: %+v", all)
	}
	if !strings.Contains(all[1].TextPreview, "hello apple world") {
		t.Errorf("snippet missing body preview: %+v", all[1])
	}
	if !strings.Contains(all[0].TextPreview, "banana body") {
		t.Errorf("snippet missing multipart preview: %+v", all[0])
	}
	uid1, uid2 := all[1].UID, all[0].UID

	unread, err := svc.Search(ctx, cfg, SearchOptions{Mailbox: "INBOX", UnreadOnly: true, Limit: 20})
	if err != nil {
		t.Fatalf("Search(unread) error = %v", err)
	}
	if len(unread) != 1 || unread[0].UID != uid2 {
		t.Errorf("unread results = %+v", unread)
	}

	queried, err := svc.Search(ctx, cfg, SearchOptions{Mailbox: "INBOX", Query: "apple", Limit: 20})
	if err != nil {
		t.Fatalf("Search(query) error = %v", err)
	}
	if len(queried) != 1 || queried[0].UID != uid1 {
		t.Errorf("query results = %+v", queried)
	}

	fromAlice, err := svc.Search(ctx, cfg, SearchOptions{Mailbox: "INBOX", FromAddress: "alice", Limit: 20})
	if err != nil {
		t.Fatalf("Search(from) error = %v", err)
	}
	if len(fromAlice) != 1 || fromAlice[0].UID != uid1 {
		t.Errorf("from results = %+v", fromAlice)
	}

	paged, err := svc.Search(ctx, cfg, SearchOptions{Mailbox: "INBOX", Limit: 1, Offset: 1})
	if err != nil {
		t.Fatalf("Search(offset) error = %v", err)
	}
	if len(paged) != 1 || paged[0].UID != uid1 {
		t.Errorf("offset results = %+v", paged)
	}

	email, err := svc.Get(ctx, cfg, "INBOX", uid1)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if email.Subject != "First mail" || email.TextBody != "hello apple world" {
		t.Errorf("Get() = %+v", email)
	}
	if email.MessageID != "<first@example.com>" || email.From.Address != "alice@example.com" {
		t.Errorf("Get() metadata = %+v", email)
	}
	if !email.IsSeen || len(email.Attachments) != 0 {
		t.Errorf("Get() flags/attachments = %+v", email)
	}

	email2, err := svc.Get(ctx, cfg, "INBOX", uid2)
	if err != nil {
		t.Fatalf("Get(msg2) error = %v", err)
	}
	if len(email2.Attachments) != 1 || email2.Attachments[0].Filename != "note.txt" || email2.Attachments[0].Size != int64(len("attached text")) {
		t.Errorf("Get(msg2) attachments = %+v", email2.Attachments)
	}
	if email2.IsSeen {
		t.Errorf("Get(msg2) should be unread")
	}

	if err := svc.MarkRead(ctx, cfg, "INBOX", uid2); err != nil {
		t.Fatalf("MarkRead() error = %v", err)
	}
	email2, err = svc.Get(ctx, cfg, "INBOX", uid2)
	if err != nil {
		t.Fatalf("Get(msg2 after mark) error = %v", err)
	}
	if !email2.IsSeen {
		t.Errorf("MarkRead() did not set seen flag")
	}
	if err := svc.MarkRead(ctx, cfg, "INBOX", 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("MarkRead(missing) error = %v, want ErrNotFound", err)
	}
	if _, err := svc.Get(ctx, cfg, "INBOX", 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(missing) error = %v, want ErrNotFound", err)
	}
}
