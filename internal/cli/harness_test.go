package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

// testEnv points snake at a scratch home and a throwaway identity key, so CLI
// tests never touch ~/.snake, ~/.ssh/id_snake or a real Bitwarden vault.
func testEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	idPath := filepath.Join(home, "id_test")
	if err := os.WriteFile(idPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SNAKE_HOME", home)
	t.Setenv("SNAKE_IDENTITY", idPath)
	t.Setenv("SNAKE_TOKEN", "")
	t.Setenv("BW_SESSION", "")
	t.Setenv("PATH", t.TempDir()) // no real bw reachable
	return home
}

// runCLI executes snake with args and returns what it wrote to stdout.
func runCLI(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	go func() { io.WriteString(inW, stdin); inW.Close() }() //nolint:errcheck
	oldOut, oldIn := os.Stdout, os.Stdin
	os.Stdout, os.Stdin = w, inR
	defer func() { os.Stdout, os.Stdin = oldOut, oldIn }()

	var buf bytes.Buffer
	done := make(chan struct{})
	go func() { io.Copy(&buf, r); close(done) }() //nolint:errcheck

	root := NewRootCmd()
	root.SetArgs(args)
	root.SetOut(w)
	root.SetErr(io.Discard)
	runErr := root.Execute()
	w.Close()
	<-done
	return buf.String(), runErr
}

func mustRun(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	out, err := runCLI(t, stdin, args...)
	if err != nil {
		t.Fatalf("snake %v: %v", args, err)
	}
	return out
}
