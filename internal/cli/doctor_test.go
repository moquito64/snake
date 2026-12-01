package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fakeBWOnPath installs a bw script reporting the given status.
func fakeBWOnPath(t *testing.T, status string) {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
case "$2" in
  --version) echo 2026.7.0 ;;
  status) echo '{"status":"` + status + `","userEmail":"t@example.com","serverUrl":null}' ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "bw"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
}

func lineFor(out, name string) string {
	for _, l := range strings.Split(out, "\n") {
		if len(l) > 7 && strings.HasPrefix(strings.TrimSpace(l[7:]), name+" ") {
			return l
		}
	}
	return ""
}

func TestDoctorHealthy(t *testing.T) {
	testEnv(t)
	fakeBWOnPath(t, "unlocked")
	mustRun(t, "", "set", "k", "v")
	out, err := runCLI(t, "", "doctor", "--offline")
	if err != nil {
		t.Fatalf("doctor failed: %v\n%s", err, out)
	}
	for name, want := range map[string]string{
		"identity": "[ok]", "bw": "[ok]", "bw login": "[ok]", "database": "[ok]",
		"sync": "[warn]", "background": "[info]",
	} {
		if l := lineFor(out, name); !strings.HasPrefix(l, want) {
			t.Errorf("%s: %q, want %s\n%s", name, l, want, out)
		}
	}
	if strings.Contains(out, "clock") {
		t.Error("--offline must skip the clock check")
	}
}

func TestDoctorWrongIdentityFails(t *testing.T) {
	home := testEnv(t)
	t.Setenv("PATH", t.TempDir()) // no bw
	mustRun(t, "", "set", "k", "v")

	// Switch to a different key: it can't unwrap this database's access key.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(priv, "")
	other := filepath.Join(home, "other_key")
	os.WriteFile(other, pem.EncodeToMemory(block), 0o644) //nolint:errcheck
	t.Setenv("SNAKE_IDENTITY", other)

	out, err := runCLI(t, "", "doctor", "--offline")
	if err == nil {
		t.Fatalf("expected failure\n%s", out)
	}
	if !strings.Contains(out, "[FAIL] identity") || !strings.Contains(out, "can't open this database") {
		t.Errorf("missing identity failure:\n%s", out)
	}
	if !strings.Contains(out, "[warn] identity") || !strings.Contains(out, "chmod 600") {
		t.Errorf("missing permission warning:\n%s", out)
	}
	if !strings.HasPrefix(lineFor(out, "bw"), "[warn]") {
		t.Errorf("missing bw should warn:\n%s", out)
	}
}

func TestClockSkew(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", time.Now().Add(-10*time.Minute).UTC().Format(http.TimeFormat))
	}))
	defer srv.Close()
	skew, err := clockSkew(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if skew < 9*time.Minute || skew > 11*time.Minute {
		t.Fatalf("skew = %s, want ~10m", skew)
	}
}
