package syncer

import (
	"bytes"
	"sort"

	"snake/internal/bitwarden"
	"snake/internal/store"
)

// Kind is what a sync action does.
type Kind string

const (
	PullCreate      Kind = "pull-create"      // new record from Bitwarden
	PullUpdate      Kind = "pull-update"      // Bitwarden copy is newer
	PullDelete      Kind = "pull-delete"      // deleted in Bitwarden (tombstone or trash)
	PushCreate      Kind = "push-create"      // new item in Bitwarden
	PushUpdate      Kind = "push-update"      // local copy is newer
	PushDelete      Kind = "push-delete"      // local tombstone is newer
	Link            Kind = "link"             // same content; record the item mapping only
	Refresh         Kind = "refresh"          // only the item's revision moved; record it (shown as unchanged)
	DeleteDuplicate Kind = "delete-duplicate" // extra item for the same key; moved to trash
	Noop            Kind = "noop"             // already in sync
	Error           Kind = "error"            // cannot be synced (see Err)
)

// IsWrite reports whether the action changes the vault or the local store.
func (k Kind) IsWrite() bool { return k != Noop && k != Error }

// LocalRecord is a local row with its plaintext value.
type LocalRecord struct {
	store.SyncRecord
}

// Action is one planned step of a sync.
type Action struct {
	Kind      Kind
	Namespace string
	Key       string
	Reason    string
	Local     *LocalRecord
	Remote    *RemoteRecord
	// Restamp means the Bitwarden item was edited outside snake; after
	// pulling it, its snake_updated_at field is rewritten to match.
	Restamp bool
	Err     error
}

// PlanOptions tunes Plan.
type PlanOptions struct {
	// Force applies the Bitwarden copy for every key present on both sides.
	Force bool
	// Exclude reports namespaces that are not synced.
	Exclude func(namespace string) bool
}

type recordKey struct{ ns, key string }

// Plan decides what to do for every record. It is pure: no I/O.
//
// live are decoded, non-trashed snake items; trash are decoded items in the
// Bitwarden trash.
func Plan(locals []LocalRecord, live []RemoteRecord, trash []RemoteRecord, opts PlanOptions) []Action {
	excluded := func(ns string) bool { return opts.Exclude != nil && opts.Exclude(ns) }

	var actions []Action
	keys := map[recordKey]bool{}

	localBy := map[recordKey]*LocalRecord{}
	for i := range locals {
		l := &locals[i]
		if excluded(l.Namespace) {
			continue
		}
		k := recordKey{l.Namespace, l.Key}
		localBy[k] = l
		keys[k] = true
	}

	// Group live items by key; extra items for the same key are duplicates
	// (e.g. two machines created the same key before syncing).
	remoteGroups := map[recordKey][]*RemoteRecord{}
	for i := range live {
		r := &live[i]
		if excluded(r.Namespace) {
			continue
		}
		k := recordKey{r.Namespace, r.Key}
		remoteGroups[k] = append(remoteGroups[k], r)
		keys[k] = true
	}
	remoteBy := map[recordKey]*RemoteRecord{}
	for k, group := range remoteGroups {
		sort.Slice(group, func(i, j int) bool {
			a, b := group[i], group[j]
			if a.EffectiveTimestamp() != b.EffectiveTimestamp() {
				return a.EffectiveTimestamp() > b.EffectiveTimestamp()
			}
			if a.RevisionTime != b.RevisionTime {
				return a.RevisionTime > b.RevisionTime
			}
			return a.ItemID > b.ItemID
		})
		remoteBy[k] = group[0]
		for _, dup := range group[1:] {
			actions = append(actions, Action{
				Kind: DeleteDuplicate, Namespace: k.ns, Key: k.key, Remote: dup,
				Reason: "duplicate item " + dup.ItemID + "; keeping " + group[0].ItemID,
			})
		}
	}

	trashBy := map[string]*RemoteRecord{}
	for i := range trash {
		trashBy[trash[i].ItemID] = &trash[i]
	}

	sorted := make([]recordKey, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].ns != sorted[j].ns {
			return sorted[i].ns < sorted[j].ns
		}
		return sorted[i].key < sorted[j].key
	})

	var main []Action
	for _, k := range sorted {
		a := planOne(localBy[k], remoteBy[k], trashBy, opts.Force)
		a.Namespace, a.Key = k.ns, k.key
		main = append(main, a)
	}
	// Duplicates are removed only after the winners have been written.
	return append(main, actions...)
}

func planOne(l *LocalRecord, r *RemoteRecord, trashBy map[string]*RemoteRecord, force bool) Action {
	switch {
	case r == nil:
		return planLocalOnly(l, trashBy)
	case l == nil:
		reason := "new in Bitwarden"
		if r.DeletedAt != nil {
			reason = "tombstone from Bitwarden"
		}
		return Action{Kind: PullCreate, Remote: r, Reason: reason}
	}

	a := Action{Local: l, Remote: r}
	remote := *r // copy: may be re-stamped below

	// Edited in the Bitwarden UI: the revision moved but snake's timestamp
	// field did not. Treat the revision time as the update time.
	if l.BWItemID == r.ItemID && l.BWRevision != "" && r.Revision != l.BWRevision &&
		remote.DeletedAt == nil && remote.EffectiveTimestamp() <= l.SyncedAt {
		if sameContent(l.SecretRecord, remote.SecretRecord) {
			return Action{Kind: Refresh, Local: l, Remote: r, Reason: "Bitwarden revision changed; content identical"}
		}
		remote.UpdatedAt = r.RevisionTime
		a.Remote = &remote
		a.Restamp = true
	}

	if !force && sameContent(l.SecretRecord, remote.SecretRecord) {
		if l.BWItemID == r.ItemID && l.BWRevision == r.Revision && !l.Pending() {
			a.Kind, a.Reason = Noop, "in sync"
		} else {
			a.Kind, a.Reason = Link, "content identical"
		}
		return a
	}

	pull := func(reason string) Action {
		a.Reason = reason
		switch {
		case remote.DeletedAt != nil:
			a.Kind = PullDelete
		default:
			a.Kind = PullUpdate
		}
		if a.Restamp {
			a.Reason = "edited in Bitwarden"
		}
		if l.DeletedAt == nil && l.Pending() {
			// An unpushed local change loses; say where to find it.
			a.Reason += "; your unsynced local value is in `snake history`"
		}
		return a
	}

	decision := ShouldApplyRemote(&l.SecretRecord, remote.SecretRecord, force)
	if decision.Apply {
		reason := "Bitwarden is newer"
		if decision.Reason == "force" {
			reason = "--force"
		}
		return pull(reason)
	}
	le, re := l.EffectiveTimestamp(), remote.EffectiveTimestamp()
	if le > re {
		a.Reason = "local is newer"
		if l.DeletedAt != nil {
			a.Kind = PushDelete
		} else {
			a.Kind = PushUpdate
		}
		a.Restamp = false
		return a
	}
	// Same timestamp, different content: Bitwarden's copy is what other
	// machines already see, so it wins the tie.
	return pull("same timestamp, content differs; Bitwarden copy wins")
}

func planLocalOnly(l *LocalRecord, trashBy map[string]*RemoteRecord) Action {
	a := Action{Local: l}
	if l.BWItemID == "" {
		a.Kind = PushCreate
		a.Reason = "new locally"
		if l.DeletedAt != nil {
			a.Reason = "local tombstone"
		}
		return a
	}
	if t, ok := trashBy[l.BWItemID]; ok {
		if t.TrashedAt >= l.EffectiveTimestamp() {
			// Both cases restore the item as a tombstone note, so the delete
			// outlives Bitwarden's 30-day trash purge.
			a.Remote = t
			a.Kind, a.Reason = PullDelete, "item moved to Bitwarden trash"
			if l.DeletedAt != nil {
				a.Reason = "already deleted; item in Bitwarden trash, keeping a tombstone"
			}
			return a
		}
		a.Kind, a.Reason = PushCreate, "changed locally after the item was trashed in Bitwarden"
		return a
	}
	if l.DeletedAt != nil {
		a.Kind, a.Reason = Noop, "already deleted; item no longer in Bitwarden"
		return a
	}
	a.Kind, a.Reason = PushCreate, "item "+l.BWItemID+" missing from Bitwarden; re-creating"
	return a
}

func sameContent(a, b store.SecretRecord) bool {
	if (a.DeletedAt == nil) != (b.DeletedAt == nil) {
		return false
	}
	if a.DeletedAt != nil {
		return true
	}
	return bytes.Equal(a.Value, b.Value) && normalizeCT(a.ContentType) == normalizeCT(b.ContentType)
}

func normalizeCT(ct string) string {
	if ct == "" {
		return "text/plain"
	}
	return ct
}

// checkPushSize marks push actions whose note would be too large.
func checkPushSize(actions []Action) {
	for i := range actions {
		a := &actions[i]
		if a.Kind != PushCreate && a.Kind != PushUpdate {
			continue
		}
		notes, _ := encodeNotes(a.Local.SecretRecord)
		if err := bitwarden.CheckNoteSize(store.FormatKey(a.Namespace, a.Key), notes); err != nil {
			a.Kind, a.Reason, a.Err = Error, "too large for a Bitwarden note", err
		}
	}
}
