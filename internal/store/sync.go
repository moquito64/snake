package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// TombstoneRetention is how long soft-delete markers are kept locally.
// Once Bitwarden sync is in use, a tombstone is only purged after it has
// also been pushed, so an unsynced delete can never be lost to GC.
const TombstoneRetention = 90 * 24 * time.Hour

// MetaLastSyncAt is the meta key holding the unix-millis time of the last
// successful Bitwarden sync.
const MetaLastSyncAt = "bw_last_sync_at"

// SyncRecord is a secret row plus its Bitwarden bookkeeping.
type SyncRecord struct {
	SecretRecord
	BWItemID   string // empty if never synced
	BWRevision string // Bitwarden revisionDate last seen/written
	SyncedAt   int64  // effective timestamp last reconciled; 0 if never
}

// EffectiveTimestamp is the later of UpdatedAt and DeletedAt.
func (r SecretRecord) EffectiveTimestamp() int64 {
	ts := r.UpdatedAt
	if r.DeletedAt != nil && *r.DeletedAt > ts {
		ts = *r.DeletedAt
	}
	return ts
}

// Pending reports whether the record has local changes not yet reconciled
// with Bitwarden.
func (r SyncRecord) Pending() bool {
	return r.BWItemID == "" || r.EffectiveTimestamp() > r.SyncedAt
}

// ListSyncRecords returns every secret row, tombstones included, with its
// Bitwarden bookkeeping.
func (s *Store) ListSyncRecords() ([]SyncRecord, error) {
	rows, err := s.db.Query(
		`SELECT namespace, key, value, updated_at, deleted_at, content_type,
		        bw_item_id, bw_revision, synced_at
		 FROM secrets
		 ORDER BY namespace, key`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SyncRecord
	for rows.Next() {
		var (
			rec      SyncRecord
			deleted  sql.NullInt64
			itemID   sql.NullString
			revision sql.NullString
			synced   sql.NullInt64
		)
		if err := rows.Scan(&rec.Namespace, &rec.Key, &rec.Value, &rec.UpdatedAt, &deleted,
			&rec.ContentType, &itemID, &revision, &synced); err != nil {
			return nil, err
		}
		if deleted.Valid {
			rec.DeletedAt = &deleted.Int64
		}
		if rec.ContentType == "" {
			rec.ContentType = "text/plain"
		}
		rec.BWItemID = itemID.String
		rec.BWRevision = revision.String
		rec.SyncedAt = synced.Int64
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SetSyncMeta records that (namespace, key) is reconciled with Bitwarden item
// itemID at the given revision and effective timestamp.
func (s *Store) SetSyncMeta(namespace, key, itemID, revision string, syncedAt int64) error {
	res, err := s.db.Exec(
		`UPDATE secrets SET bw_item_id = ?, bw_revision = ?, synced_at = ?
		 WHERE namespace = ? AND key = ?`,
		nullableString(itemID), nullableString(revision), syncedAt, namespace, key,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("secret %s/%s: %w", namespace, key, ErrSecretNotFound)
	}
	return nil
}

// ApplyRemote writes a record pulled from Bitwarden (value already encrypted
// with the local access key) together with its sync bookkeeping, atomically.
func (s *Store) ApplyRemote(record SecretRecord, itemID, revision string) error {
	value := record.Value
	if value == nil {
		value = []byte{}
	}
	contentType := record.ContentType
	if contentType == "" {
		contentType = "text/plain"
	}
	return s.withTx(func(tx *sql.Tx) error {
		if err := archiveTx(tx, record.Namespace, record.Key, HistorySync); err != nil {
			return err
		}
		return applyRemoteTx(tx, record, value, contentType, itemID, revision)
	})
}

func applyRemoteTx(tx *sql.Tx, record SecretRecord, value []byte, contentType, itemID, revision string) error {
	_, err := tx.Exec(
		`INSERT INTO secrets(namespace, key, value, updated_at, deleted_at, content_type,
		                     bw_item_id, bw_revision, synced_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(namespace, key) DO UPDATE SET
		 value = excluded.value,
		 updated_at = excluded.updated_at,
		 deleted_at = excluded.deleted_at,
		 content_type = excluded.content_type,
		 bw_item_id = excluded.bw_item_id,
		 bw_revision = excluded.bw_revision,
		 synced_at = excluded.synced_at`,
		record.Namespace, record.Key, value, record.UpdatedAt, nullableInt64(record.DeletedAt),
		contentType, nullableString(itemID), nullableString(revision), record.EffectiveTimestamp(),
	)
	return err
}

// IsSynced reports whether (namespace, key) has ever been reconciled with
// Bitwarden.
func (s *Store) IsSynced(namespace, key string) (bool, error) {
	var itemID sql.NullString
	err := s.db.QueryRow(`SELECT bw_item_id FROM secrets WHERE namespace = ? AND key = ?`,
		namespace, key).Scan(&itemID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return itemID.Valid && itemID.String != "", err
}

// GetMeta returns a meta value, or "" if unset.
func (s *Store) GetMeta(key string) (string, error) {
	var value string
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

func (s *Store) SetMeta(key, value string) error {
	_, err := s.db.Exec(
		`INSERT INTO meta(key, value) VALUES(?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		key, value,
	)
	return err
}

// LastSyncAt returns the unix-millis time of the last successful Bitwarden
// sync, or 0 if sync has never run.
func (s *Store) LastSyncAt() (int64, error) {
	raw, err := s.GetMeta(MetaLastSyncAt)
	if err != nil || raw == "" {
		return 0, err
	}
	return strconv.ParseInt(raw, 10, 64)
}

// PurgeExpiredTombstones hard-deletes tombstones older than cutoff (unix
// millis) and reports how many rows were removed. Once Bitwarden sync has
// been used, only tombstones already pushed (synced_at >= deleted_at) are
// eligible, so a delete made on an offline machine still propagates.
func (s *Store) PurgeExpiredTombstones(cutoff int64) (int64, error) {
	lastSync, err := s.LastSyncAt()
	if err != nil {
		return 0, err
	}
	query := `DELETE FROM secrets WHERE deleted_at IS NOT NULL AND deleted_at < ?`
	if lastSync > 0 {
		query += ` AND synced_at IS NOT NULL AND synced_at >= deleted_at`
	}
	res, err := s.db.Exec(query, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}
