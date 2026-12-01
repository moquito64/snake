package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunInjectsSecrets(t *testing.T) {
	home := testEnv(t)
	t.Setenv("PATH", "/usr/bin:/bin") // need sh/printf; still no bw here
	mustRun(t, "", "set", "demo-api-token", "demo-token")
	mustRun(t, "line\n", "set", "dns@work") // stdin value with trailing newline
	mustRun(t, "", "set", "vm@work", "vm-tok")

	show := []string{"--", "sh", "-c", `printf '%s|%s|%s' "$API" "$DNS" "$VM"`}

	out := mustRun(t, "", append([]string{"run", "-e", "API=demo-api-token", "-e", "DNS=dns@work", "-e", "VM=vm@work"}, show...)...)
	if out != "demo-token|line|vm-tok" {
		t.Fatalf("got %q", out)
	}

	// --no-trim keeps the newline.
	out = mustRun(t, "", "run", "--no-trim", "-e", "DNS=dns@work", "--", "sh", "-c", `printf '%s' "$DNS"`)
	if out != "line\n" {
		t.Fatalf("no-trim: %q", out)
	}

	// Env file + --from, with -e overriding.
	envFile := filepath.Join(home, ".snake.env")
	os.WriteFile(envFile, []byte("# comment\nexport API=demo-api-token\n\nDNS=dns@work\n"), 0o600) //nolint:errcheck
	out = mustRun(t, "", "run", "--from", "@work", "-f", envFile, "-e", "VM=demo-api-token", "--",
		"sh", "-c", `printf '%s|%s|%s' "$API" "$DNS" "$VM"`)
	if out != "demo-token|line|demo-token" {
		t.Fatalf("file/from/override: %q", out)
	}
}

func TestRunErrorsAndExitCode(t *testing.T) {
	testEnv(t)
	t.Setenv("PATH", "/usr/bin:/bin")
	mustRun(t, "", "set", "a", "1")

	_, err := runCLI(t, "", "run", "-e", "A=a", "-e", "B=missing", "-e", "C=nope@work", "--", "sh", "-c", "touch should-not-run")
	if err == nil || !strings.Contains(err.Error(), "could not resolve 2 variable(s); nothing was run") {
		t.Fatalf("err = %v", err)
	}
	if _, statErr := os.Stat("should-not-run"); statErr == nil {
		os.Remove("should-not-run")
		t.Fatal("command ran despite missing keys")
	}

	_, err = runCLI(t, "", "run", "-e", "A=a", "--", "sh", "-c", "exit 3")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 3 {
		t.Fatalf("exit code not passed through: %v", err)
	}

	for _, args := range [][]string{
		{"run", "-e", "1BAD=a", "--", "true"},
		{"run", "-e", "NOEQUALS", "--", "true"},
		{"run", "--", "true"},
		{"run", "-e", "A=a", "true"}, // missing --
	} {
		if _, err := runCLI(t, "", args...); err == nil {
			t.Errorf("%v: expected error", args)
		}
	}
}

func TestEnvNameForKey(t *testing.T) {
	for in, want := range map[string]string{
		"demo-api-token":         "DEMO_API_TOKEN",
		"OPENCODE_DEMO_PASSWORD": "OPENCODE_DEMO_PASSWORD",
		"9lives":                 "_9LIVES",
		"me@x.io":                "ME_X_IO",
	} {
		if got := envNameForKey(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestRunRedact(t *testing.T) {
	testEnv(t)
	t.Setenv("PATH", "/usr/bin:/bin")
	mustRun(t, "", "set", "tok", "fake-token-1234")
	mustRun(t, "", "set", "pin", "42") // too short to redact
	mustRun(t, "line\n", "set", "nl")  // only redacted as "line" (trimmed) by default

	// Capture the child's stderr, which runWithEnv takes from os.Stderr.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origStderr := os.Stderr
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = origStderr })
	errOut := make(chan string)
	go func() {
		var b strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				errOut <- b.String()
				return
			}
		}
	}()

	out := mustRun(t, "", "run", "--redact", "-e", "TOK=tok", "-e", "PIN=pin", "-e", "NL=nl", "--",
		"sh", "-c", `printf 'out %s %s %s' "$TOK" "$PIN" "$NL"; printf 'err %s' "$TOK" >&2`)
	os.Stderr = origStderr
	w.Close()
	if out != "out [REDACTED:TOK] 42 [REDACTED:NL]" {
		t.Fatalf("stdout: %q", out)
	}
	if got := <-errOut; got != "err [REDACTED:TOK]" {
		t.Fatalf("stderr: %q", got)
	}

	// With --no-trim the injected value includes the newline, and so does
	// what gets redacted.
	out = mustRun(t, "", "run", "--redact", "--no-trim", "-e", "NL=nl", "--", "sh", "-c", `printf '%s|' "$NL"`)
	if out != "[REDACTED:NL]|" {
		t.Fatalf("no-trim: %q", out)
	}

	// Without the flag nothing changes.
	out = mustRun(t, "", "run", "-e", "TOK=tok", "--", "sh", "-c", `printf '%s' "$TOK"`)
	if out != "fake-token-1234" {
		t.Fatalf("default path: %q", out)
	}

	// Exit codes still pass through.
	_, err = runCLI(t, "", "run", "--redact", "-e", "TOK=tok", "--", "sh", "-c", `printf '%s' "$TOK"; exit 5`)
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 5 {
		t.Fatalf("exit code not passed through: %v", err)
	}
}
