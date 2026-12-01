package store

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const metaSyncLock = "sync_lock"

// ErrSyncLocked is returned when another process holds the sync lock.
var ErrSyncLocked = fmt.Errorf("another snake sync is running")

// AcquireSyncLock takes a lease-based lock so only one sync (manual or
// background) runs at a time. The lease expires on its own if the holder
// dies. release frees it early.
func (s *Store) AcquireSyncLock(lease time.Duration) (release func(), err error) {
	now := time.Now().UnixMilli()
	value := fmt.Sprintf("%d:%d", now+lease.Milliseconds(), os.Getpid())
	// One statement, so acquisition is atomic across processes: insert, or
	// take over only an expired lease.
	res, err := s.db.Exec(
		`INSERT INTO meta(key, value) VALUES(?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value
		 WHERE CAST(substr(meta.value, 1, instr(meta.value, ':') - 1) AS INTEGER) < ?`,
		metaSyncLock, value, now,
	)
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrSyncLocked
	}
	return func() {
		// Only delete our own lease.
		_, _ = s.db.Exec(`DELETE FROM meta WHERE key = ? AND value = ?`, metaSyncLock, value)
	}, nil
}

// Background sync state, kept in the meta table so any snake process can
// report on the background syncer.
const (
	MetaBgEnabled     = "bg_enabled"
	MetaBgIntervalMs  = "bg_interval_ms"
	MetaBgPID         = "bg_pid"
	MetaBgHeartbeatAt = "bg_heartbeat_at"
	MetaBgLastOKAt    = "bg_last_ok_at"
	MetaBgLastError   = "bg_last_error"
	MetaBgLastErrorAt = "bg_last_error_at"
	MetaBgErrorKind   = "bg_error_kind"
)

// Background error kinds.
const (
	BgErrorSession = "session" // vault locked / logged out; daemon exited
	BgErrorSync    = "sync"    // a sync run failed (will retry)
)

// BackgroundState is the recorded state of the background syncer.
type BackgroundState struct {
	Enabled     bool
	Interval    time.Duration
	PID         int
	HeartbeatAt int64
	LastOKAt    int64
	LastError   string
	LastErrorAt int64
	ErrorKind   string
}

func (s *Store) BackgroundState() (BackgroundState, error) {
	rows, err := s.db.Query(`SELECT key, value FROM meta WHERE key LIKE 'bg\_%' ESCAPE '\'`)
	if err != nil {
		return BackgroundState{}, err
	}
	defer rows.Close()
	var st BackgroundState
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return st, err
		}
		n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		switch k {
		case MetaBgEnabled:
			st.Enabled = v == "1"
		case MetaBgIntervalMs:
			st.Interval = time.Duration(n) * time.Millisecond
		case MetaBgPID:
			st.PID = int(n)
		case MetaBgHeartbeatAt:
			st.HeartbeatAt = n
		case MetaBgLastOKAt:
			st.LastOKAt = n
		case MetaBgLastError:
			st.LastError = v
		case MetaBgLastErrorAt:
			st.LastErrorAt = n
		case MetaBgErrorKind:
			st.ErrorKind = v
		}
	}
	return st, rows.Err()
}

// SetMetas writes several meta values in one transaction; an empty value
// deletes the key.
func (s *Store) SetMetas(values map[string]string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for k, v := range values {
		if v == "" {
			_, err = tx.Exec(`DELETE FROM meta WHERE key = ?`, k)
		} else {
			_, err = tx.Exec(`INSERT INTO meta(key, value) VALUES(?, ?)
				ON CONFLICT(key) DO UPDATE SET value = excluded.value`, k, v)
		}
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}
