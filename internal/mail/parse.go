package mail

import (
	"bytes"
	"io"
	"mime"
	stdmail "net/mail"
	"strings"
	"time"

	"github.com/emersion/go-message"
	_ "github.com/emersion/go-message/charset"
	gomail "github.com/emersion/go-message/mail"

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
	root, err := message.Read(bytes.NewReader(raw))
	if err != nil && !message.IsUnknownCharset(err) {
		return nil, err
	}

	out := &parsedMessage{}
	if subject, err := root.Header.Text("Subject"); err == nil {
		out.Subject = subject
	}
	out.From = parseAddressList(&root.Header, "From")
	out.To = parseAddressList(&root.Header, "To")
	out.Cc = parseAddressList(&root.Header, "Cc")
	if rawDate := root.Header.Get("Date"); rawDate != "" {
		if date, err := stdmail.ParseDate(rawDate); err == nil && !date.IsZero() {
			out.Date = &date
		}
	}
	out.MessageID = strings.TrimSpace(root.Header.Get("Message-ID"))

	p := messageParser{opts: opts, out: out}
	p.walk(root, err != nil)

	switch {
	case strings.TrimSpace(p.textPlain) != "":
		out.TextBody = p.textPlain
	case strings.TrimSpace(p.textHTML) != "":
		out.TextBody = htmlToText(p.textHTML)
	default:
		out.TextBody = p.textPlain
	}
	return out, nil
}

type messageParser struct {
	opts      parseOptions
	out       *parsedMessage
	textPlain string
	textHTML  string
}

func (p *messageParser) walk(entity *message.Entity, decodeErr bool) {
	if entity == nil {
		return
	}
	mediaType, typeParams, _ := parseMediaHeader(&entity.Header, "Content-Type")
	disposition, dispParams, _ := parseMediaHeader(&entity.Header, "Content-Disposition")

	filename := ""
	hasFilename := false
	if value, ok := dispParams["filename"]; ok {
		filename, hasFilename = value, true
	} else if value, ok := typeParams["name"]; ok {
		filename, hasFilename = value, true
	}

	if disposition == "attachment" || hasFilename {
		if p.opts.collectAttachments {
			n, _ := io.Copy(io.Discard, entity.Body)
			if filename != "" {
				contentType := mediaType
				if contentType == "" {
					contentType = "application/octet-stream"
				}
				p.out.Attachments = append(p.out.Attachments, Attachment{
					Filename:    filename,
					ContentType: contentType,
					Size:        n,
				})
			}
		}
		return
	}

	if strings.HasPrefix(mediaType, "multipart/") {
		mr := entity.MultipartReader()
		if mr == nil {
			return
		}
		defer mr.Close()
		for {
			part, err := mr.NextPart()
			if err != nil {
				if part != nil {
					p.walk(part, true)
				}
				if message.IsUnknownCharset(err) || message.IsUnknownEncoding(err) {
					continue
				}
				break
			}
			p.walk(part, false)
		}
		return
	}
	if decodeErr {
		return
	}
	switch mediaType {
	case "text/plain":
		if p.textPlain == "" {
			p.textPlain = readLimited(entity.Body, p.opts.maxInlineBytes)
		}
	case "text/html":
		if p.textHTML == "" {
			p.textHTML = readLimited(entity.Body, p.opts.maxInlineBytes)
		}
	}
}

func parseMediaHeader(h *message.Header, key string) (string, map[string]string, error) {
	raw := h.Get(key)
	if strings.TrimSpace(raw) == "" {
		if strings.EqualFold(key, "Content-Type") {
			return "text/plain", nil, nil
		}
		return "", nil, nil
	}
	value, params, err := mime.ParseMediaType(raw)
	if err != nil {
		return "", nil, err
	}
	decoded := make(map[string]string, len(params))
	decoder := mime.WordDecoder{CharsetReader: message.CharsetReader}
	for k, v := range params {
		key := strings.ToLower(k)
		if word, err := decoder.DecodeHeader(v); err == nil {
			decoded[key] = word
		} else {
			decoded[key] = ""
		}
	}
	return strings.ToLower(value), decoded, nil
}

func parseAddressList(h *message.Header, key string) []Address {
	list, err := gomail.ParseAddressList(h.Get(key))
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
