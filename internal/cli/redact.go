package cli

import (
	"bytes"
	"io"
	"sort"
	"sync"
)

// minRedactLen is the shortest value --redact will replace. Shorter values
// ("1", "yes", "dev") would mangle ordinary output far more often than they
// would hide a secret.
const minRedactLen = 4

type redaction struct {
	value       []byte
	replacement []byte
}

// redactWriter replaces every occurrence of a secret value with
// [REDACTED:NAME] before passing output on to w.
//
// A value can be split across Write calls, so bytes that could still be the
// start of a value are held back until the next Write (or Close) decides
// them. Only an actual partial match is held, never more than
// (longest value - 1) bytes, so ordinary output goes through as soon as it
// is written. Overlapping values are matched longest first.
type redactWriter struct {
	mu   sync.Mutex
	w    io.Writer
	reds []redaction // longest value first
	held []byte
	err  error
}

// newRedactWriter builds a writer for the name -> value map, skipping empty
// values and values shorter than minRedactLen. If several names share a
// value, the alphabetically first name is used.
func newRedactWriter(w io.Writer, env map[string]string) *redactWriter {
	names := make([]string, 0, len(env))
	for name := range env {
		names = append(names, name)
	}
	sort.Strings(names)
	seen := map[string]bool{}
	var reds []redaction
	for _, name := range names {
		v := env[name]
		if len(v) < minRedactLen || seen[v] {
			continue
		}
		seen[v] = true
		reds = append(reds, redaction{value: []byte(v), replacement: []byte("[REDACTED:" + name + "]")})
	}
	sort.SliceStable(reds, func(i, j int) bool { return len(reds[i].value) > len(reds[j].value) })
	return &redactWriter{w: w, reds: reds}
}

// Write always reports len(p) on success: held-back bytes count as written.
func (r *redactWriter) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return 0, r.err
	}
	if len(r.reds) == 0 {
		if _, err := r.w.Write(p); err != nil {
			r.err = err
			return 0, err
		}
		return len(p), nil
	}
	r.held = append(r.held, p...)
	out, rest := r.scan(r.held, false)
	r.held = append(r.held[:0], rest...)
	if len(out) > 0 {
		if _, err := r.w.Write(out); err != nil {
			r.err = err
			return 0, err
		}
	}
	return len(p), nil
}

// Close writes out anything still held back. It does not close w.
func (r *redactWriter) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil || len(r.held) == 0 {
		return r.err
	}
	out, _ := r.scan(r.held, true)
	r.held = nil
	if _, err := r.w.Write(out); err != nil {
		r.err = err
	}
	return r.err
}

// scan returns the redacted output for buf and, unless final, the tail that
// could still become a match once more bytes arrive.
func (r *redactWriter) scan(buf []byte, final bool) (out, rest []byte) {
	out = make([]byte, 0, len(buf))
	i := 0
next:
	for i < len(buf) {
		tail := buf[i:]
		for _, red := range r.reds { // longest first
			if bytes.HasPrefix(tail, red.value) {
				out = append(out, red.replacement...)
				i += len(red.value)
				continue next
			}
			// A longer value that may still complete wins over a shorter
			// one that already matches, so wait for more bytes.
			if !final && len(tail) < len(red.value) && bytes.HasPrefix(red.value, tail) {
				return out, tail
			}
		}
		out = append(out, buf[i])
		i++
	}
	return out, nil
}
