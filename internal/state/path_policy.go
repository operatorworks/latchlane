package state

import (
	"strings"

	"golang.org/x/text/cases"
)

// ReservedName folds names for reserved-path comparison only. Keep the original
// spelling for filesystem operations. HFS+ ignores these 16 characters during
// name comparison (Apple TN1150, case folding table's ignorable characters).
func ReservedName(name string) string {
	return cases.Fold().String(strings.Map(func(r rune) rune {
		if r >= '\u200c' && r <= '\u200f' || r >= '\u202a' && r <= '\u202e' || r >= '\u206a' && r <= '\u206f' || r == '\ufeff' {
			return -1
		}
		return r
	}, name))
}
