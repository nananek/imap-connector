package mail

import (
	"bytes"
	"io"
	"strings"
	"time"

	_ "github.com/emersion/go-message/charset"
	"github.com/emersion/go-message/mail"

	"golang.org/x/net/html"
)

type parsedMessage struct {
	Subject     string
	From        []Address
	To          []Address
	Cc          []Address
	Date        *time.Time
	MessageID   string
	TextBody    string
	Attachments []Attachment
}

type parseOptions struct {
	collectAttachments bool
	maxInlineBytes     int
}

const defaultMaxInlineBytes = 8 << 20

func parseMessage(raw []byte, opts parseOptions) (*parsedMessage, error) {
	if opts.maxInlineBytes <= 0 {
		opts.maxInlineBytes = defaultMaxInlineBytes
	}
	mr, err := mail.CreateReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer mr.Close()

	out := &parsedMessage{}
	if subject, err := mr.Header.Subject(); err == nil {
		out.Subject = subject
	} else {
		out.Subject = decodeHeaderFallback(&mr.Header, "Subject")
	}
	out.From = parseAddressList(&mr.Header, "From")
	out.To = parseAddressList(&mr.Header, "To")
	out.Cc = parseAddressList(&mr.Header, "Cc")
	if date, err := mr.Header.Date(); err == nil && !date.IsZero() {
		out.Date = &date
	}
	out.MessageID = decodeHeaderFallback(&mr.Header, "Message-ID")

	var textPlain, textHTML string
	for {
		part, err := mr.NextPart()
		if err != nil {
			// 部分取得で途中が切れている場合も、読めた範囲を返す。
			break
		}
		contentType := "text/plain"
		if h, ok := part.Header.(interface {
			ContentType() (string, map[string]string, error)
		}); ok {
			if ct, _, ctErr := h.ContentType(); ctErr == nil && ct != "" {
				contentType = ct
			}
		}

		switch h := part.Header.(type) {
		case *mail.InlineHeader:
			body := readLimited(part.Body, opts.maxInlineBytes)
			switch contentType {
			case "text/plain":
				if textPlain == "" {
					textPlain = body
				}
			case "text/html":
				if textHTML == "" {
					textHTML = body
				}
			}
			_ = h
		case *mail.AttachmentHeader:
			if !opts.collectAttachments {
				continue
			}
			filename, _ := h.Filename()
			if filename == "" {
				continue
			}
			n, _ := io.Copy(io.Discard, part.Body)
			out.Attachments = append(out.Attachments, Attachment{
				Filename:    filename,
				ContentType: contentType,
				Size:        n,
			})
		}
	}

	switch {
	case strings.TrimSpace(textPlain) != "":
		out.TextBody = textPlain
	case strings.TrimSpace(textHTML) != "":
		out.TextBody = htmlToText(textHTML)
	default:
		out.TextBody = textPlain
	}
	return out, nil
}

func decodeHeaderFallback(h *mail.Header, key string) string {
	return strings.TrimSpace(h.Get(key))
}

func parseAddressList(h *mail.Header, key string) []Address {
	list, err := h.AddressList(key)
	if err != nil {
		return nil
	}
	out := make([]Address, 0, len(list))
	for _, a := range list {
		if a == nil {
			continue
		}
		out = append(out, Address{Name: a.Name, Address: a.Address})
	}
	return out
}

func readLimited(r io.Reader, max int) string {
	data, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if len(data) > max {
		data = data[:max]
	}
	if len(data) == 0 && err != nil {
		return ""
	}
	return strings.ToValidUTF8(string(data), "")
}

var blockElements = map[string]bool{
	"address": true, "article": true, "aside": true, "blockquote": true,
	"div": true, "dl": true, "fieldset": true, "figcaption": true, "figure": true,
	"footer": true, "form": true, "h1": true, "h2": true, "h3": true, "h4": true,
	"h5": true, "h6": true, "header": true, "hr": true, "li": true, "main": true,
	"nav": true, "ol": true, "p": true, "pre": true, "section": true, "table": true,
	"tr": true, "ul": true,
}

func htmlToText(input string) string {
	doc, err := html.Parse(strings.NewReader(input))
	if err != nil {
		return input
	}
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "script", "style", "head", "noscript":
				return
			case "br":
				b.WriteByte('\n')
				return
			}
			if blockElements[n.Data] {
				b.WriteByte('\n')
			}
		}
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
		if n.Type == html.ElementNode && blockElements[n.Data] {
			b.WriteByte('\n')
		}
	}
	walk(doc)
	return strings.TrimSpace(b.String())
}
