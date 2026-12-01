package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// createV1DB builds a database in the pre-Bitwarden (v1) shape, including
// the relay-era sync_state table, with one live secret and one tombstone.
func createV1DB(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range []string{
		`CREATE TABLE secrets (namespace TEXT NOT NULL, key TEXT NOT NULL, value BLOB NOT NULL,
			updated_at INTEGER NOT NULL, deleted_at INTEGER NULL,
			content_type TEXT NOT NULL DEFAULT 'text/plain', PRIMARY KEY(namespace, key))`,
		`CREATE TABLE sync_state (alias TEXT PRIMARY KEY, last_sync_at INTEGER NOT NULL)`,
		`INSERT INTO sync_state VALUES ('macbook', 1)`,
		`INSERT INTO secrets VALUES ('default', 'kitty', x'01020304', 1000, NULL, 'text/plain')`,
		`INSERT INTO secrets VALUES ('work', 'gone', x'', 1000, 2000, 'text/plain')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMigrateV1ToV2KeepsDataAndBacksUp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "db.sqlite")
	createV1DB(t, path)

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := st.userVersion()
	if err != nil || v != SchemaVersion {
		t.Fatalf("user_version = %d, %v; want %d", v, err, SchemaVersion)
	}
	if exists, _ := st.tableExists("sync_state"); exists {
		t.Fatal("sync_state should be dropped")
	}
	recs, err := st.ListSyncRecords()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[0].Key != "kitty" || string(recs[0].Value) != "\x01\x02\x03\x04" || recs[1].DeletedAt == nil {
		t.Fatalf("data not preserved: %+v", recs)
	}
	if recs[0].BWItemID != "" || !recs[0].Pending() {
		t.Fatalf("migrated record should be unsynced/pending: %+v", recs[0])
	}
	st.Close()

	backups, _ := filepath.Glob(filepath.Join(dir, "backups", "*-pre-v*", "db.sqlite"))
	if len(backups) != 1 {
		t.Fatalf("expected one pre-migration backup, got %v", backups)
	}
	if info, err := os.Stat(backups[0]); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup perms: %v %v", info, err)
	}
	bk, err := sql.Open("sqlite", "file:"+backups[0]+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer bk.Close()
	var n int
	if err := bk.QueryRow(`SELECT COUNT(*) FROM secrets`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("backup rows = %d, %v", n, err)
	}

	// Re-opening an up-to-date DB must not migrate or back up again.
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	backups, _ = filepath.Glob(filepath.Join(dir, "backups", "*", "db.sqlite"))
	if len(backups) != 1 {
		t.Fatalf("unexpected extra backup: %v", backups)
	}
}

func TestFreshDBNoBackup(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if _, err := os.Stat(filepath.Join(dir, "backups")); !os.IsNotExist(err) {
		t.Fatalf("fresh DB should not create backups dir: %v", err)
	}
}

func TestApplyRemoteAndSyncMeta(t *testing.T) {
	st := openTemp(t)
	if err := st.ApplyRemote(SecretRecord{Namespace: "default", Key: "k", Value: []byte("c"), UpdatedAt: 500}, "item-1", "rev-1"); err != nil {
		t.Fatal(err)
	}
	recs, _ := st.ListSyncRecords()
	if len(recs) != 1 || recs[0].BWItemID != "item-1" || recs[0].BWRevision != "rev-1" || recs[0].SyncedAt != 500 || recs[0].Pending() {
		t.Fatalf("unexpected: %+v", recs)
	}
	// A local edit makes it pending again but keeps the item mapping.
	if err := st.UpsertSecret("default", "k", []byte("d"), 600, "text/plain"); err != nil {
		t.Fatal(err)
	}
	recs, _ = st.ListSyncRecords()
	if recs[0].BWItemID != "item-1" || !recs[0].Pending() {
		t.Fatalf("expected pending with item id kept: %+v", recs[0])
	}
	if err := st.SetSyncMeta("default", "k", "item-1", "rev-2", 600); err != nil {
		t.Fatal(err)
	}
	if ok, _ := st.IsSynced("default", "k"); !ok {
		t.Fatal("expected IsSynced")
	}
	if err := st.SetSyncMeta("default", "missing", "x", "y", 1); err == nil {
		t.Fatal("expected not-found error")
	}
}

func TestPurgeExpiredTombstonesRespectsSync(t *testing.T) {
	st := openTemp(t)
	for _, k := range []string{"synced", "unsynced"} {
		if err := st.UpsertSecret("default", k, []byte("c"), 100, ""); err != nil {
			t.Fatal(err)
		}
		if err := st.SoftDeleteSecret("default", k, 200); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetSyncMeta("default", "synced", "id", "rev", 200); err != nil {
		t.Fatal(err)
	}

	// Once sync has run, only the pushed tombstone is eligible.
	if err := st.SetMeta(MetaLastSyncAt, strconv.Itoa(300)); err != nil {
		t.Fatal(err)
	}
	n, err := st.PurgeExpiredTombstones(1000)
	if err != nil || n != 1 {
		t.Fatalf("purged %d, %v; want only the synced tombstone", n, err)
	}
	recs, _ := st.ListSyncRecords()
	if len(recs) != 1 || recs[0].Key != "unsynced" {
		t.Fatalf("unsynced tombstone must survive GC: %+v", recs)
	}
}

func TestPurgeExpiredTombstonesWithoutSync(t *testing.T) {
	st := openTemp(t)
	if err := st.UpsertSecret("default", "k", []byte("c"), 100, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SoftDeleteSecret("default", "k", 200); err != nil {
		t.Fatal(err)
	}
	if n, err := st.PurgeExpiredTombstones(1000); err != nil || n != 1 {
		t.Fatalf("purged %d, %v; want 1 when sync was never used", n, err)
	}
}

func openTemp(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}
