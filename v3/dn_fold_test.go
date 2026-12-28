package ldap

import (
	"bytes"
	"strings"
	"testing"
	"unicode"
)

func TestFoldStringMatchesEqualFold(t *testing.T) {
	pairs := [][2]string{
		{"sn", "\u017fn"}, // U+017F LATIN SMALL LETTER LONG S
		{"S", "\u017f"},
		{"k", "\u212a"}, // U+212A KELVIN SIGN
		{"K", "\u212a"},
		{"CN", "cn"},
		{"\u00c4", "\u00e4"}, // Ä / ä
	}
	for _, p := range pairs {
		if !strings.EqualFold(p[0], p[1]) || !bytes.EqualFold([]byte(p[0]), []byte(p[1])) {
			t.Fatalf("sanity check failed for pair %q, %q", p[0], p[1])
		}
		f0, f1 := foldString(p[0]), foldString(p[1])
		if f0 != f1 {
			t.Errorf("foldString(%q)=%q != foldString(%q)=%q", p[0], f0, p[1], f1)
		}
	}

	// Verify DN canonicalization agrees with EqualFold for AttributeTypeAndValue.
	a := &AttributeTypeAndValue{Type: "sn", Value: "Smith"}
	b := &AttributeTypeAndValue{Type: "\u017fn", Value: "Smith"}
	if !a.EqualFold(b) || a.String() != b.String() {
		t.Fatalf("expected EqualFold=%v and equal String() (%q vs %q)", a.EqualFold(b), a.String(), b.String())
	}

	// Exhaustively check every rune in the same SimpleFold cycle folds identically.
	for r := rune(0); r <= 0xFFFF; r++ {
		if !unicode.IsPrint(r) {
			continue
		}
		want := foldString(string(r))
		for r2 := unicode.SimpleFold(r); r2 != r; r2 = unicode.SimpleFold(r2) {
			if got := foldString(string(r2)); got != want {
				t.Fatalf("rune U+%04X folds to %q, but folded partner U+%04X folds to %q", r, want, r2, got)
			}
		}
	}
}
