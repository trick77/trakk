package apix

import "unicode/utf8"

// Clip cuts s to at most n bytes on a rune boundary: a clipped string stays valid UTF-8.
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
