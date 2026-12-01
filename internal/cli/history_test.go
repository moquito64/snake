package cli

import (
	"strings"
	"testing"
)

func TestHistoryGetVersionAndRestore(t *testing.T) {
	testEnv(t)
	mustRun(t, "", "set", "k", "v1")
	mustRun(t, "", "set", "k", "v2")

	out := mustRun(t, "", "history", "k", "-v")
	if !strings.Contains(out, "current") || !strings.Contains(out, "v2") || !strings.Contains(out, "1 ") || !strings.Contains(out, "v1") {
		t.Fatalf("history output:\n%s", out)
	}
	if out := mustRun(t, "", "history", "k"); strings.Contains(out, "v1") {
		t.Fatalf("values shown without -v:\n%s", out)
	}
	if got := mustRun(t, "", "get", "--version", "1", "k"); got != "v1" {
		t.Fatalf("get --version 1 = %q", got)
	}

	mustRun(t, "", "restore", "k")
	if got := mustRun(t, "", "get", "k"); got != "v1" {
		t.Fatalf("after restore: %q", got)
	}
	// Deleted secrets can be restored too.
	mustRun(t, "", "delete", "k")
	if _, err := runCLI(t, "", "get", "k"); err == nil {
		t.Fatal("expected deleted")
	}
	mustRun(t, "", "restore", "k", "1")
	if got := mustRun(t, "", "get", "k"); got != "v1" {
		t.Fatalf("after restoring deleted: %q", got)
	}
	if _, err := runCLI(t, "", "restore", "k", "99"); err == nil || !strings.Contains(err.Error(), "has versions 1-") {
		t.Fatalf("bad version: %v", err)
	}
}
