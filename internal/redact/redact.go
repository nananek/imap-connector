package redact

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	maxNames        = 500
	maxCustomRules  = 50
	maxAllowlist    = 50
	maxPatternBytes = 1024
	maxLabelRunes   = 32
)

var labelRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

var (
	emailRe  = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	phoneRes = mustCompileAll(
		`\+[0-9]{1,3}(?:[ \-][0-9]{1,4}){2,5}`,
		`\+[0-9]{8,15}`,
		`\(0[0-9]{1,4}\)[ \-]?[0-9]{1,4}-?[0-9]{3,4}`,
		`0[0-9]{1,4}-[0-9]{1,4}-?[0-9]{3,4}`,
		`\b0[0-9]{9,10}\b`,
	)
	secretPatterns = []compiledPattern{
		{re: regexp.MustCompile(`(?i)\bBearer\s+([A-Za-z0-9._~+/=\-]{8,})`), group: 1},
		{re: regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|passcode|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\s*[:=]\s*["']?([^\s"',;、。<>]{3,})`), group: 1},
		{re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), group: 0},
		{re: regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), group: 0},
	}
)

func mustCompileAll(patterns ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		out = append(out, regexp.MustCompile(p))
	}
	return out
}

// CustomRule は管理画面から追加できる正規表現ルール。
type CustomRule struct {
	Label   string `json:"label"`
	Pattern string `json:"pattern"`
	Enabled bool   `json:"enabled"`
}

// Config はリダクションの設定。
type Config struct {
	Names                 []string     `json:"names"`
	RedactEmails          bool         `json:"redact_emails"`
	RedactPhones          bool         `json:"redact_phones"`
	RedactSecrets         bool         `json:"redact_secrets"`
	RedactHeaderAddresses bool         `json:"redact_header_addresses"`
	CustomRules           []CustomRule `json:"custom_rules"`
	Allowlist             []string     `json:"allowlist"`
}

// DefaultConfig は既定のリダクション設定を返す。
// 名前辞書は空から開始し、メールアドレス・電話番号・秘密情報パターンを有効にする。
// From/To/Cc のアドレス自体は残し、表示名だけ伏せる。
func DefaultConfig() Config {
	return Config{
		RedactEmails:          true,
		RedactPhones:          true,
		RedactSecrets:         true,
		RedactHeaderAddresses: false,
	}
}

// Normalized は前後の空白を除き、空の項目を落としたコピーを返す。
func (c Config) Normalized() Config {
	out := c
	out.Names = cleanList(c.Names)
	out.Allowlist = cleanList(c.Allowlist)

	seenNames := make(map[string]struct{}, len(out.Names))
	names := out.Names[:0]
	for _, name := range out.Names {
		key := strings.ToLower(name)
		if _, ok := seenNames[key]; ok {
			continue
		}
		seenNames[key] = struct{}{}
		names = append(names, name)
	}
	out.Names = names

	rules := make([]CustomRule, 0, len(c.CustomRules))
	for _, r := range c.CustomRules {
		r.Label = strings.TrimSpace(r.Label)
		r.Pattern = strings.TrimSpace(r.Pattern)
		if r.Label == "" && r.Pattern == "" {
			continue
		}
		rules = append(rules, r)
	}
	out.CustomRules = rules
	return out
}

func cleanList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// Validate は設定を検証する。
func (c Config) Validate() error {
	_, err := New(c)
	return err
}

type compiledPattern struct {
	re    *regexp.Regexp
	group int
}

type rule struct {
	re          *regexp.Regexp
	group       int
	replacement string
	order       int
}

// Engine はコンパイル済みのリダクションルール。
type Engine struct {
	rules                 []rule
	allowlist             []*regexp.Regexp
	redactHeaderAddresses bool
}

// New は設定を検証し、コンパイル済みの Engine を返す。
func New(cfg Config) (*Engine, error) {
	cfg = cfg.Normalized()
	if len(cfg.Names) > maxNames {
		return nil, fmt.Errorf("names must be %d or fewer", maxNames)
	}
	if len(cfg.CustomRules) > maxCustomRules {
		return nil, fmt.Errorf("custom rules must be %d or fewer", maxCustomRules)
	}
	if len(cfg.Allowlist) > maxAllowlist {
		return nil, fmt.Errorf("allowlist must be %d or fewer", maxAllowlist)
	}

	e := &Engine{redactHeaderAddresses: cfg.RedactHeaderAddresses}
	add := func(re *regexp.Regexp, group int, replacement string) {
		e.rules = append(e.rules, rule{re: re, group: group, replacement: replacement, order: len(e.rules)})
	}

	for _, name := range cfg.Names {
		if len(name) > 256 {
			return nil, errors.New("each name must be 256 bytes or shorter")
		}
		re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(name))
		if err != nil {
			return nil, fmt.Errorf("invalid name pattern: %w", err)
		}
		add(re, 0, "[REDACTED:NAME]")
	}
	if cfg.RedactEmails {
		add(emailRe, 0, "[REDACTED:EMAIL]")
	}
	if cfg.RedactPhones {
		for _, re := range phoneRes {
			add(re, 0, "[REDACTED:PHONE]")
		}
	}
	if cfg.RedactSecrets {
		for _, p := range secretPatterns {
			add(p.re, p.group, "[REDACTED:SECRET]")
		}
	}
	for _, cr := range cfg.CustomRules {
		if err := validateCustomRule(cr); err != nil {
			return nil, err
		}
		re := regexp.MustCompile(cr.Pattern)
		if cr.Enabled {
			add(re, 0, "[REDACTED:"+cr.Label+"]")
		}
	}
	for _, pattern := range cfg.Allowlist {
		if len(pattern) > maxPatternBytes {
			return nil, fmt.Errorf("allowlist pattern must be %d bytes or shorter", maxPatternBytes)
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid allowlist pattern: %w", err)
		}
		if re.MatchString("") {
			return nil, errors.New("allowlist pattern must not match the empty string")
		}
		e.allowlist = append(e.allowlist, re)
	}
	return e, nil
}

func validateCustomRule(cr CustomRule) error {
	if cr.Label == "" {
		return errors.New("custom rule label must not be empty")
	}
	if len([]rune(cr.Label)) > maxLabelRunes || !labelRe.MatchString(cr.Label) {
		return fmt.Errorf("custom rule label must match %s", labelRe.String())
	}
	if cr.Pattern == "" {
		return errors.New("custom rule pattern must not be empty")
	}
	if len(cr.Pattern) > maxPatternBytes {
		return fmt.Errorf("custom rule pattern must be %d bytes or shorter", maxPatternBytes)
	}
	re, err := regexp.Compile(cr.Pattern)
	if err != nil {
		return fmt.Errorf("invalid custom rule pattern for %q: %w", cr.Label, err)
	}
	if re.MatchString("") {
		return fmt.Errorf("custom rule %q must not match the empty string", cr.Label)
	}
	return nil
}

type interval struct{ start, end int }

type match struct {
	start, end  int
	replacement string
	order       int
}

// Redact はテキストに全ルールを一度だけ適用する。
func (e *Engine) Redact(text string) string {
	if e == nil || text == "" || len(e.rules) == 0 {
		return text
	}

	allowed := e.allowedIntervals(text)
	matches := make([]match, 0, 8)
	for _, r := range e.rules {
		indexes := r.re.FindAllStringSubmatchIndex(text, -1)
		for _, idx := range indexes {
			g := r.group
			if g*2+1 >= len(idx) {
				continue
			}
			start, end := idx[g*2], idx[g*2+1]
			if start < 0 || end <= start {
				continue
			}
			if overlapsAny(start, end, allowed) {
				continue
			}
			matches = append(matches, match{
				start:       start,
				end:         end,
				replacement: r.replacement,
				order:       r.order,
			})
		}
	}
	if len(matches) == 0 {
		return text
	}

	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].start != matches[j].start {
			return matches[i].start < matches[j].start
		}
		if matches[i].end != matches[j].end {
			return matches[i].end > matches[j].end
		}
		return matches[i].order < matches[j].order
	})

	var b strings.Builder
	b.Grow(len(text) + 32)
	cursor := 0
	acceptedEnd := -1
	for _, m := range matches {
		if m.start < acceptedEnd {
			continue
		}
		b.WriteString(text[cursor:m.start])
		b.WriteString(m.replacement)
		cursor = m.end
		acceptedEnd = m.end
	}
	b.WriteString(text[cursor:])
	return b.String()
}

func (e *Engine) allowedIntervals(text string) []interval {
	if len(e.allowlist) == 0 {
		return nil
	}
	var spans []interval
	for _, re := range e.allowlist {
		for _, idx := range re.FindAllStringIndex(text, -1) {
			if idx[1] > idx[0] {
				spans = append(spans, interval{idx[0], idx[1]})
			}
		}
	}
	if len(spans) == 0 {
		return nil
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end < spans[j].end
	})
	merged := make([]interval, 0, len(spans))
	merged = append(merged, spans[0])
	for _, s := range spans[1:] {
		last := &merged[len(merged)-1]
		if s.start < last.end {
			if s.end > last.end {
				last.end = s.end
			}
			continue
		}
		merged = append(merged, s)
	}
	return merged
}

func overlapsAny(start, end int, spans []interval) bool {
	for _, s := range spans {
		if start < s.end && end > s.start {
			return true
		}
	}
	return false
}

// RedactAddress はヘッダーのメールアドレスを、設定に応じて伏せる。
func (e *Engine) RedactAddress(address string) string {
	if e == nil || !e.redactHeaderAddresses || address == "" {
		return address
	}
	return e.Redact(address)
}
