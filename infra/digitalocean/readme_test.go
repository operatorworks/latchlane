package digitalocean

import (
	"os"
	"strings"
	"testing"
)

// Stable comment markers identify both shell blocks and heredoc bodies. Return
// the documented bytes unchanged, including any nested snippet markers.
func documentedSnippet(t *testing.T, id string) string {
	t.Helper()
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal("read documented procedure")
	}
	text := string(raw)
	begin, end := "# latchlane:"+id+":begin\n", "# latchlane:"+id+":end\n"
	if strings.Count(text, begin) != 1 || strings.Count(text, end) != 1 {
		t.Fatalf("documented snippet %q must have exactly one begin and end marker", id)
	}
	_, rest, _ := strings.Cut(text, begin)
	code, _, found := strings.Cut(rest, end)
	if !found {
		t.Fatalf("documented snippet %q ends before it begins", id)
	}
	return code
}
