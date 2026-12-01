package syncer

import "snake/internal/store"

type MergeResult struct {
	Apply  bool
	Reason string
}

func ShouldApplyRemote(local *store.SecretRecord, remote store.SecretRecord, force bool) MergeResult {
	if force {
		return MergeResult{Apply: true, Reason: "force"}
	}
	if local == nil {
		return MergeResult{Apply: true, Reason: "missing-local"}
	}
	if effectiveTimestamp(remote) > effectiveTimestamp(*local) {
		return MergeResult{Apply: true, Reason: "newer-remote"}
	}
	return MergeResult{Apply: false, Reason: "local-newer-or-equal"}
}

func effectiveTimestamp(record store.SecretRecord) int64 {
	ts := record.UpdatedAt
	if record.DeletedAt != nil && *record.DeletedAt > ts {
		ts = *record.DeletedAt
	}
	return ts
}
