package cli

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"snake/internal/bitwarden"
	"snake/internal/bitwarden/bwtest"
	"snake/internal/config"
	snakecrypto "snake/internal/crypto"
	"snake/internal/store"
)

func TestBackgroundWarnings(t *testing.T) {
	now := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	ms := func(d time.Duration) int64 { return now.Add(-d).UnixMilli() }
	alive := func(int) bool { return true }
	dead := func(int) bool { return false }
	healthy := store.BackgroundState{Enabled: true, Interval: 5 * time.Minute, PID: 99,
		HeartbeatAt: ms(2 * time.Minute), LastOKAt: ms(2 * time.Minute)}

	cases := []struct {
		name  string
		mod   func(*store.BackgroundState)
		alive func(int) bool
		want  string // substring; "" = no warning
	}{
		{"healthy", func(*store.BackgroundState) {}, alive, ""},
		{"disabled", func(s *store.BackgroundState) { s.Enabled = false; s.PID = 0 }, dead, ""},
		{"process gone (reboot)", func(*store.BackgroundState) {}, dead, "not running (last ran 2m ago)"},
		{"stale heartbeat", func(s *store.BackgroundState) { s.HeartbeatAt = ms(20 * time.Minute) }, alive, "not running"},
		{"never ran", func(s *store.BackgroundState) { s.HeartbeatAt = 0; s.PID = 0 }, dead, "never ran"},
		{"session expired", func(s *store.BackgroundState) {
			s.ErrorKind, s.LastError, s.LastErrorAt, s.PID = store.BgErrorSession, "Bitwarden vault is locked or logged out", ms(time.Minute), 0
		}, dead, "Run `snake sync start` to unlock again"},
		{"sync failing", func(s *store.BackgroundState) {
			s.ErrorKind, s.LastError, s.LastErrorAt = store.BgErrorSync, "bw sync: network down", ms(30*time.Second)
		}, alive, "failed just now (last success 2m ago): bw sync: network down"},
		{"old error, newer success", func(s *store.BackgroundState) {
			s.ErrorKind, s.LastError, s.LastErrorAt = store.BgErrorSync, "old", ms(time.Hour)
		}, alive, ""},
	}
	for _, tc := range cases {
		st := healthy
		tc.mod(&st)
		got := strings.Join(backgroundWarnings(st, now, tc.alive), "\n")
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func newBgApp(t *testing.T) (*app, []byte) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	key, err := snakecrypto.RandomKey()
	if err != nil {
		t.Fatal(err)
	}
	return &app{store: st, cfg: config.Config{}}, key
}

func putSecret(t *testing.T, a *app, key []byte, k, v string) {
	t.Helper()
	c, err := snakecrypto.Encrypt(key, []byte(v))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.UpsertSecret("default", k, c, time.Now().UnixMilli(), "text/plain"); err != nil {
		t.Fatal(err)
	}
}

func TestBackgroundRunOnceRecordsOutcome(t *testing.T) {
	ctx := context.Background()
	a, key := newBgApp(t)
	v := bwtest.New()
	putSecret(t, a, key, "k", "v")

	if err := backgroundRunOnce(ctx, a, v, key); err != nil {
		t.Fatal(err)
	}
	st, _ := a.store.BackgroundState()
	if st.LastOKAt == 0 || st.HeartbeatAt == 0 || st.LastError != "" {
		t.Fatalf("after success: %+v", st)
	}
	if ok, _ := a.store.IsSynced("default", "k"); !ok {
		t.Fatal("record not synced")
	}

	// A record that can't be pushed is a recorded (retryable) failure.
	putSecret(t, a, key, "big", strings.Repeat("x", bitwarden.MaxNoteBytes+1))
	if err := backgroundRunOnce(ctx, a, v, key); err == nil {
		t.Fatal("expected failure for oversized record")
	}
	st, _ = a.store.BackgroundState()
	if st.ErrorKind != store.BgErrorSync || !strings.Contains(st.LastError, "1 record(s) could not be synced") {
		t.Fatalf("after record failure: %+v", st)
	}

	// Vault errors are recorded too.
	v.Fail = func(op, name string) error {
		if op == "sync" {
			return errors.New("bw sync: network down")
		}
		return nil
	}
	_ = backgroundRunOnce(ctx, a, v, key)
	st, _ = a.store.BackgroundState()
	if st.LastError != "bw sync: network down" {
		t.Fatalf("vault error not recorded: %+v", st)
	}
	v.Fail = nil

	// Locked vault ends the daemon with a session error.
	v.StatusValue = bitwarden.StatusLocked
	if err := backgroundRunOnce(ctx, a, v, key); !errors.Is(err, errSessionGone) {
		t.Fatalf("locked: %v", err)
	}
	st, _ = a.store.BackgroundState()
	if st.ErrorKind != store.BgErrorSession {
		t.Fatalf("session error not recorded: %+v", st)
	}
}

func TestBackgroundRunOnceSkipsWhileAnotherSyncRuns(t *testing.T) {
	a, key := newBgApp(t)
	v := bwtest.New()
	putSecret(t, a, key, "k", "v")
	release, err := a.store.AcquireSyncLock(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := backgroundRunOnce(context.Background(), a, v, key); err != nil {
		t.Fatal(err)
	}
	if v.Writes != 0 {
		t.Fatal("must not sync while the lock is held")
	}
}
