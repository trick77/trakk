package apix

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Clip keeps short strings and cuts long ones on a rune boundary, never past n bytes.
func TestClip(t *testing.T) {
	if got := Clip("abc", 2); got != "ab" {
		t.Errorf("ascii: %q", got)
	}
	if got := Clip("abc", 5); got != "abc" {
		t.Errorf("short: %q", got)
	}
	if got := Clip(strings.Repeat("é", 5), 5); got != "éé" || !utf8.ValidString(got) {
		t.Errorf("runes: %q", got)
	}
}
