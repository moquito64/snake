package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseSelection(t *testing.T) {
	cases := []struct {
		input   string
		want    Selection
		wantErr bool
	}{
		{input: "", want: Selection{Kind: SelectAll}},
		{input: "work", want: Selection{Kind: SelectNamespace, Namespace: "work"}},
		{input: "@work", want: Selection{Kind: SelectNamespace, Namespace: "work"}},
		{input: "api-key@work", want: Selection{Kind: SelectSingle, Namespace: "work", Key: "api-key"}},
		{input: "work/api-key", want: Selection{Kind: SelectSingle, Namespace: "work", Key: "api-key"}},
		{input: "@", wantErr: true},
		{input: "key@", wantErr: true},
		{input: "/key", wantErr: true},
		{input: "ns/", wantErr: true},
	}
	for _, tc := range cases {
		got, err := ParseSelection(tc.input)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseSelection(%q): expected error, got %+v", tc.input, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseSelection(%q): unexpected error: %v", tc.input, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseSelection(%q) = %+v, want %+v", tc.input, got, tc.want)
		}
	}
}

func TestGetActiveSecretTombstoneIsNotFound(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Now().UTC().UnixMilli()
	if err := st.UpsertSecret("default", "gone", []byte("cipher"), now, "text/plain"); err != nil {
		t.Fatal(err)
	}
	if err := st.SoftDeleteSecret("default", "gone", now+1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetActiveSecret("default", "gone"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound for tombstoned secret, got %v", err)
	}
	if err := st.SoftDeleteSecret("default", "missing", now); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound deleting missing secret, got %v", err)
	}
}

func TestOpenRestrictsFilePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "db.sqlite")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertSecret("default", "k", []byte("c"), 1, ""); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Stat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s: mode %o, want 600", filepath.Base(p), perm)
		}
	}
}

func TestParseKeySpecEscapedAt(t *testing.T) {
	cases := []struct {
		input, ns, key string
		namesDB        bool
	}{
		{"kitty", "default", "kitty", false},
		{"github@password.db", "password.db", "github", true},
		{`me\@gmail.com`, "default", "me@gmail.com", false},
		{`me\@gmail.com@work`, "work", "me@gmail.com", true},
		{"me@gmail.com", "gmail.com", "me", true},
		{`work/me\@x`, "work", "me@x", false},
		{"key@", "default", "key@", false},
	}
	for _, tc := range cases {
		ns, key, err := ParseKeySpec(tc.input)
		if err != nil || ns != tc.ns || key != tc.key {
			t.Errorf("ParseKeySpec(%q) = %q, %q, %v; want %q, %q", tc.input, ns, key, err, tc.ns, tc.key)
		}
		if got := KeySpecNamesDB(tc.input); got != tc.namesDB {
			t.Errorf("KeySpecNamesDB(%q) = %v", tc.input, got)
		}
		if tc.key == "key@" {
			continue // trailing @ is literal; not round-trippable through FormatKey
		}
		// FormatKey output parses back to the same pair.
		ns2, key2, err := ParseKeySpec(FormatKey(ns, key))
		if err != nil || ns2 != ns || key2 != key {
			t.Errorf("round trip %q -> %q -> %q, %q", tc.input, FormatKey(ns, key), ns2, key2)
		}
	}
}
