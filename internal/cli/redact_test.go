package cli

import (
	"bytes"
	"strings"
	"testing"
)

// All values here are fake.
func TestRedactWriter(t *testing.T) {
	env := map[string]string{
		"TOKEN": "s3cr3t-token",
		"PASS":  "hunter22",
		"LONG":  "hunter22-extended", // overlaps PASS
		"SHORT": "abc",               // under minRedactLen: left alone
		"EMPTY": "",
	}
	for _, tc := range []struct {
		name   string
		writes []string
		want   string
	}{
		{"no secret", []string{"hello world\n"}, "hello world\n"},
		{"single write", []string{"tok=s3cr3t-token\n"}, "tok=[REDACTED:TOKEN]\n"},
		{"split across two writes", []string{"tok=s3cr3", "t-token done"}, "tok=[REDACTED:TOKEN] done"},
		{"split byte by byte", strings.Split("a hunter22 b", ""), "a [REDACTED:PASS] b"},
		{"multiple values", []string{"hunter22 and s3cr3t-token\n"}, "[REDACTED:PASS] and [REDACTED:TOKEN]\n"},
		{"repeated value", []string{"hunter22hunter22"}, "[REDACTED:PASS][REDACTED:PASS]"},
		{"overlap longest first", []string{"x hunter22-extended y"}, "x [REDACTED:LONG] y"},
		{"overlap split", []string{"hunter22", "-extended"}, "[REDACTED:LONG]"},
		{"shorter matches when longer diverges", []string{"hunter22", "-ex", "!"}, "[REDACTED:PASS]-ex!"},
		{"short value left alone", []string{"abc abc"}, "abc abc"},
		{"near miss", []string{"s3cr3t-tokeN"}, "s3cr3t-tokeN"},
		{"partial prefix flushed on close", []string{"ends with s3cr"}, "ends with s3cr"},
		{"full value at end flushed on close", []string{"x", "hunter22"}, "x[REDACTED:PASS]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			w := newRedactWriter(&out, env)
			for _, s := range tc.writes {
				n, err := w.Write([]byte(s))
				if err != nil || n != len(s) {
					t.Fatalf("Write(%q) = %d, %v", s, n, err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if out.String() != tc.want {
				t.Fatalf("got %q, want %q", out.String(), tc.want)
			}
		})
	}
}

// Output that can't be the start of a value must not wait for more writes.
func TestRedactWriterIsPrompt(t *testing.T) {
	var out bytes.Buffer
	w := newRedactWriter(&out, map[string]string{"TOKEN": "s3cr3t-token"})
	w.Write([]byte("Password: ")) //nolint:errcheck
	if out.String() != "Password: " {
		t.Fatalf("held back unrelated output: %q", out.String())
	}
	w.Write([]byte("progress 50% s3")) //nolint:errcheck
	if out.String() != "Password: progress 50% " {
		t.Fatalf("held back too much or too little: %q", out.String())
	}
}

func TestRedactWriterNoValues(t *testing.T) {
	var out bytes.Buffer
	w := newRedactWriter(&out, map[string]string{"A": "", "B": "xy"})
	w.Write([]byte("xy plain")) //nolint:errcheck
	if out.String() != "xy plain" {
		t.Fatalf("got %q", out.String())
	}
}
