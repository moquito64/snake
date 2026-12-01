package store

import (
	"database/sql"
	"fmt"
	"time"
)

// HistoryLimit is how many previous values are kept per key.
const HistoryLimit = 20

// Why a value went to history.
const (
	HistorySet     = "set"     // overwritten locally (set, clip push, UI)
	HistoryDelete  = "delete"  // deleted locally
	HistorySync    = "sync"    // replaced or deleted by a sync pull
	HistoryRestore = "restore" // replaced by snake restore
)

// HistoryEntry is a previous value of a secret. Value is encrypted with the
// access key, like the live value.
type HistoryEntry struct {
	ID          int64
	Namespace   string
	Key         string
	Value       []byte
	ContentType string
	UpdatedAt   int64 // when this value was originally written
	ReplacedAt  int64 // when it stopped being current
	Reason      string
}

func (s *Store) migrateV3() error {
	return s.withTx(func(tx *sql.Tx) error {
		for _, stmt := range []string{
			`CREATE TABLE IF NOT EXISTS secret_history (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				namespace TEXT NOT NULL,
				key TEXT NOT NULL,
				value BLOB NOT NULL,
				content_type TEXT NOT NULL,
				updated_at INTEGER NOT NULL,
				replaced_at INTEGER NOT NULL,
				reason TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_secret_history_key ON secret_history(namespace, key, id)`,
			`PRAGMA user_version = 3`,
		} {
			if _, err := tx.Exec(stmt); err != nil {
				return err
			}
		}
		return nil
	})
}

// archiveTx copies the current live value of (namespace, key), if any, into
// history and trims history to HistoryLimit entries for that key.
func archiveTx(tx *sql.Tx, namespace, key, reason string) error {
	res, err := tx.Exec(
		`INSERT INTO secret_history(namespace, key, value, content_type, updated_at, replaced_at, reason)
		 SELECT namespace, key, value, content_type, updated_at, ?, ?
		 FROM secrets
		 WHERE namespace = ? AND key = ? AND deleted_at IS NULL`,
		time.Now().UTC().UnixMilli(), reason, namespace, key,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	_, err = tx.Exec(
		`DELETE FROM secret_history
		 WHERE namespace = ? AND key = ? AND id NOT IN (
		   SELECT id FROM secret_history WHERE namespace = ? AND key = ?
		   ORDER BY id DESC LIMIT ?)`,
		namespace, key, namespace, key, HistoryLimit,
	)
	return err
}

// ListHistory returns previous values of a key, newest first.
func (s *Store) ListHistory(namespace, key string) ([]HistoryEntry, error) {
	rows, err := s.db.Query(
		`SELECT id, namespace, key, value, content_type, updated_at, replaced_at, reason
		 FROM secret_history
		 WHERE namespace = ? AND key = ?
		 ORDER BY id DESC`,
		namespace, key,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HistoryEntry
	for rows.Next() {
		var e HistoryEntry
		if err := rows.Scan(&e.ID, &e.Namespace, &e.Key, &e.Value, &e.ContentType, &e.UpdatedAt, &e.ReplacedAt, &e.Reason); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// HistoryVersion returns version n (1 = the most recent previous value).
func (s *Store) HistoryVersion(namespace, key string, n int) (*HistoryEntry, error) {
	entries, err := s.ListHistory(namespace, key)
	if err != nil {
		return nil, err
	}
	if n < 1 || n > len(entries) {
		if len(entries) == 0 {
			return nil, fmt.Errorf("%s has no history", FormatKey(namespace, key))
		}
		return nil, fmt.Errorf("%s has versions 1-%d, not %d", FormatKey(namespace, key), len(entries), n)
	}
	return &entries[n-1], nil
}

// RestoreSecret makes history version n the current value again, as a new
// write at updatedAt (so it syncs like any other change). The value it
// replaces goes to history.
func (s *Store) RestoreSecret(namespace, key string, n int, updatedAt int64) (*HistoryEntry, error) {
	entry, err := s.HistoryVersion(namespace, key, n)
	if err != nil {
		return nil, err
	}
	if err := s.upsertSecret(namespace, key, entry.Value, updatedAt, entry.ContentType, HistoryRestore); err != nil {
		return nil, err
	}
	return entry, nil
}
