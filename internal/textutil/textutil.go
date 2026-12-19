package textutil

import "strings"

// TruncateRunes は文字単位で max 文字に切り詰め、切り詰めたかを返す。
func TruncateRunes(s string, max int) (string, bool) {
	if max < 0 {
		max = 0
	}
	count := 0
	for i := range s {
		if count == max {
			return s[:i], true
		}
		count++
	}
	return s, false
}

// CollapseWhitespace は連続する空白・改行を 1 つの半角スペースにまとめる。
func CollapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
