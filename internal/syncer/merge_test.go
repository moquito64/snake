package syncer

import (
	"testing"

	"snake/internal/store"
)

func TestShouldApplyRemoteWhenRemoteUpdatedAtIsNewer(t *testing.T) {
	local := &store.SecretRecord{Namespace: "n", Key: "k", UpdatedAt: 1000}
	remote := store.SecretRecord{Namespace: "n", Key: "k", UpdatedAt: 2000}
	result := ShouldApplyRemote(local, remote, false)
	if !result.Apply {
		t.Fatalf("expected remote to apply, got %s", result.Reason)
	}
}

func TestShouldApplyRemoteDeleteWhenDeleteIsNewerThanLocalUpdate(t *testing.T) {
	deletedAt := int64(3000)
	local := &store.SecretRecord{Namespace: "n", Key: "k", UpdatedAt: 2000}
	remote := store.SecretRecord{Namespace: "n", Key: "k", UpdatedAt: 1000, DeletedAt: &deletedAt}
	result := ShouldApplyRemote(local, remote, false)
	if !result.Apply {
		t.Fatalf("expected remote tombstone to win, got %s", result.Reason)
	}
}

func TestShouldNotApplyOlderRemoteWithoutForce(t *testing.T) {
	local := &store.SecretRecord{Namespace: "n", Key: "k", UpdatedAt: 3000}
	remote := store.SecretRecord{Namespace: "n", Key: "k", UpdatedAt: 1000}
	result := ShouldApplyRemote(local, remote, false)
	if result.Apply {
		t.Fatalf("expected local to win, got %s", result.Reason)
	}
}

func TestForceAlwaysAppliesRemote(t *testing.T) {
	local := &store.SecretRecord{Namespace: "n", Key: "k", UpdatedAt: 3000}
	remote := store.SecretRecord{Namespace: "n", Key: "k", UpdatedAt: 1000}
	result := ShouldApplyRemote(local, remote, true)
	if !result.Apply {
		t.Fatalf("expected force to apply remote, got %s", result.Reason)
	}
}
