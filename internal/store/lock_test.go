package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSyncLockExclusiveAcrossConnections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.sqlite")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path) // a second "process"
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	release, err := a.AcquireSyncLock(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcquireSyncLock(time.Minute); !errors.Is(err, ErrSyncLocked) {
		t.Fatalf("second acquire: %v", err)
	}
	release()
	releaseB, err := b.AcquireSyncLock(time.Minute)
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	releaseB()

	// An expired lease (holder died) can be taken over.
	if _, err := a.AcquireSyncLock(-time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcquireSyncLock(time.Minute); err != nil {
		t.Fatalf("takeover of expired lease: %v", err)
	}
}

func TestBackgroundStateRoundTrip(t *testing.T) {
	st := openTemp(t)
	if err := st.SetMetas(map[string]string{
		MetaBgEnabled: "1", MetaBgIntervalMs: "300000", MetaBgPID: "42",
		MetaBgLastError: "boom", MetaBgErrorKind: BgErrorSync,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := st.BackgroundState()
	if err != nil {
		t.Fatal(err)
	}
	if !got.Enabled || got.Interval != 5*time.Minute || got.PID != 42 || got.LastError != "boom" || got.ErrorKind != BgErrorSync {
		t.Fatalf("state = %+v", got)
	}
	if err := st.SetMetas(map[string]string{MetaBgLastError: "", MetaBgEnabled: "0"}); err != nil {
		t.Fatal(err)
	}
	got, _ = st.BackgroundState()
	if got.Enabled || got.LastError != "" {
		t.Fatalf("after clear: %+v", got)
	}
}
