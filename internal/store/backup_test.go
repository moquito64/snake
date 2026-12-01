package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestBackupIncludesWALAndIsPrivate(t *testing.T) {
	st := openTemp(t)
	// Writes stay in the WAL until a checkpoint; the backup must include them.
	for _, k := range []string{"a", "b", "c"} {
		if err := st.UpsertSecret("default", k, []byte("c"), 1, ""); err != nil {
			t.Fatal(err)
		}
	}
	dest := filepath.Join(t.TempDir(), "nested", "db.sqlite")
	if err := st.Backup(dest); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dest)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup perms: %v %v", info, err)
	}
	db, err := sql.Open("sqlite", "file:"+dest+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM secrets`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("backup rows = %d, %v", n, err)
	}
	if err := st.Backup(dest); err == nil {
		t.Fatal("backup must not overwrite an existing file")
	}
}

func TestRotateBackupsOnlyTouchesOwnDirs(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"20260101-000000-snake-backup",
		"20260102-000000-snake-backup",
		"20260103-000000-snake-backup",
		"20261014-091636",        // manual backup: never rotated
		"20261014-094852-pre-v2", // pre-migration backup: never rotated
	} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	removed, err := RotateBackups(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{filepath.Join(dir, "20260101-000000-snake-backup")}; !reflect.DeepEqual(removed, want) {
		t.Fatalf("removed %v, want %v", removed, want)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 4 {
		t.Fatalf("expected 4 dirs left, got %d", len(entries))
	}
	if removed, _ := RotateBackups(dir, 0); removed != nil {
		t.Fatal("keep=0 must not remove anything")
	}
	if removed, err := RotateBackups(filepath.Join(dir, "missing"), 3); err != nil || removed != nil {
		t.Fatalf("missing dir: %v %v", removed, err)
	}
}
