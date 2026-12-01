package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func completions(t *testing.T, args ...string) []string {
	t.Helper()
	out := mustRun(t, "", append([]string{"__complete"}, args...)...)
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line != "" && !strings.HasPrefix(line, ":") && !strings.HasPrefix(line, "Completion ended") {
			names = append(names, line)
		}
	}
	return names
}

func TestCompletionOfKeysAndDBs(t *testing.T) {
	home := testEnv(t)
	// Before snake is used, Tab must not create the database.
	if got := completions(t, "get", ""); len(got) != 0 {
		t.Fatalf("got %v on empty home", got)
	}
	if _, err := os.Stat(filepath.Join(home, "db.sqlite")); !os.IsNotExist(err) {
		t.Fatal("completion created the database")
	}

	mustRun(t, "", "set", "kitty", "meow")
	mustRun(t, "", "set", "kettle", "hot")
	mustRun(t, "", "set", "api@work", "x")
	mustRun(t, "", "set", `me\@gmail.com`, "y")
	mustRun(t, "", "set", "gone", "z")
	mustRun(t, "", "delete", "gone")

	if got := strings.Join(completions(t, "get", "k"), ","); got != "kettle,kitty" {
		t.Errorf("get k -> %q", got)
	}
	if got := strings.Join(completions(t, "get", ""), ","); got != `kettle,kitty,me\@gmail.com,api@work` {
		t.Errorf("get '' -> %q", got)
	}
	if got := strings.Join(completions(t, "delete", "--db", "work", ""), ","); got != "api" {
		t.Errorf("delete --db work -> %q", got)
	}
	if got := strings.Join(completions(t, "list", "@w"), ","); got != "@work" {
		t.Errorf("list @w -> %q", got)
	}
	if got := strings.Join(completions(t, "get", "--db", "w"), ","); got != "work" {
		t.Errorf("--db w -> %q", got)
	}
	if got := completions(t, "get", "kitty", ""); len(got) != 0 {
		t.Errorf("second arg should not complete: %v", got)
	}
}
