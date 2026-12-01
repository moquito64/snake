package syncer

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"snake/internal/bitwarden"
	snakecrypto "snake/internal/crypto"
	"snake/internal/store"
)

// Options configures Run.
type Options struct {
	DryRun bool
	Force  bool
	// Folder is the Bitwarden folder holding snake's items.
	Folder string
	// ExcludeNamespaces are not synced in either direction.
	ExcludeNamespaces []string
	// Now is the clock; time.Now if nil.
	Now func() time.Time
}

// Report is the outcome of a sync.
type Report struct {
	Actions []Action
	// Warnings are non-fatal problems (e.g. malformed items that were skipped).
	Warnings []string
	// FolderMissing is set on a dry run when the folder does not exist yet.
	FolderMissing bool
}

// Failed returns actions that ended in an error.
func (r *Report) Failed() []Action {
	var out []Action
	for _, a := range r.Actions {
		if a.Err != nil {
			out = append(out, a)
		}
	}
	return out
}

// Count returns how many actions have the given kind (successful ones only).
func (r *Report) Count(kinds ...Kind) int {
	n := 0
	for _, a := range r.Actions {
		if a.Err != nil {
			continue
		}
		for _, k := range kinds {
			if a.Kind == k {
				n++
			}
		}
	}
	return n
}

// Run reconciles the local store with Bitwarden. Values are decrypted with
// accessKey before being pushed and re-encrypted with it when pulled.
//
// A failure on one record does not stop the others; failed actions carry
// Err. The returned error is reserved for problems that stop the whole sync
// (vault unreachable, store unreadable).
func Run(ctx context.Context, st *store.Store, vault bitwarden.Vault, accessKey []byte, opts Options) (*Report, error) {
	if opts.Folder == "" {
		return nil, errors.New("sync: Bitwarden folder name is empty")
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	report := &Report{}

	if err := vault.Sync(ctx); err != nil {
		return nil, err
	}
	folderID, err := vault.EnsureFolder(ctx, opts.Folder, !opts.DryRun)
	if err != nil {
		return nil, err
	}
	var live, trash []RemoteRecord
	if folderID == "" {
		report.FolderMissing = true
	} else {
		items, err := vault.ListItems(ctx, folderID)
		if err != nil {
			return nil, err
		}
		trashed, err := vault.ListTrash(ctx, folderID)
		if err != nil {
			return nil, err
		}
		live = decodeAll(items, report)
		trash = decodeAll(trashed, report)
	}

	rows, err := st.ListSyncRecords()
	if err != nil {
		return nil, err
	}
	locals := make([]LocalRecord, 0, len(rows))
	var undecryptable []Action
	for _, row := range rows {
		if row.DeletedAt == nil {
			plain, err := snakecrypto.Decrypt(accessKey, row.Value)
			if err != nil {
				undecryptable = append(undecryptable, Action{
					Kind: Error, Namespace: row.Namespace, Key: row.Key,
					Reason: "cannot decrypt local value",
					Err:    fmt.Errorf("%s: decrypt local value: %w", store.FormatKey(row.Namespace, row.Key), err),
				})
				continue
			}
			row.Value = plain
		}
		locals = append(locals, LocalRecord{SyncRecord: row})
	}

	exclude := map[string]bool{}
	for _, ns := range opts.ExcludeNamespaces {
		exclude[ns] = true
	}
	skip := map[recordKey]bool{}
	for _, a := range undecryptable {
		skip[recordKey{a.Namespace, a.Key}] = true
	}
	actions := Plan(locals, filterKeys(live, skip), trash, PlanOptions{
		Force:   opts.Force,
		Exclude: func(ns string) bool { return exclude[ns] },
	})
	checkPushSize(actions)
	report.Actions = append(undecryptable, actions...)

	if opts.DryRun {
		return report, nil
	}
	for i := range report.Actions {
		a := &report.Actions[i]
		if a.Kind.IsWrite() {
			a.Err = execute(ctx, st, vault, accessKey, folderID, a)
		}
	}
	if err := st.SetMeta(store.MetaLastSyncAt, strconv.FormatInt(now().UTC().UnixMilli(), 10)); err != nil {
		return report, err
	}
	return report, nil
}

func decodeAll(items []bitwarden.Item, report *Report) []RemoteRecord {
	var out []RemoteRecord
	for _, it := range items {
		if !IsSnakeItem(it) {
			continue
		}
		rec, err := DecodeItem(it)
		if err != nil {
			report.Warnings = append(report.Warnings, "skipping "+err.Error())
			continue
		}
		out = append(out, rec)
	}
	return out
}

func filterKeys(recs []RemoteRecord, skip map[recordKey]bool) []RemoteRecord {
	if len(skip) == 0 {
		return recs
	}
	var out []RemoteRecord
	for _, r := range recs {
		if !skip[recordKey{r.Namespace, r.Key}] {
			out = append(out, r)
		}
	}
	return out
}

func execute(ctx context.Context, st *store.Store, vault bitwarden.Vault, accessKey []byte, folderID string, a *Action) error {
	switch a.Kind {
	case PullCreate, PullUpdate, PullDelete:
		rec := a.Remote.SecretRecord
		itemID, revision := a.Remote.ItemID, a.Remote.Revision
		if a.Remote.TrashedAt != 0 {
			// Trashed in the Bitwarden UI. Bitwarden purges its trash after
			// 30 days, so restore the item and turn it into a tombstone note
			// that machines syncing later will still see.
			rec = a.Local.SecretRecord
			deleted := a.Remote.TrashedAt
			if rec.DeletedAt != nil && *rec.DeletedAt > deleted {
				deleted = *rec.DeletedAt
			}
			rec.DeletedAt = &deleted
			rec.Value = nil
			if err := vault.Restore(ctx, itemID); err != nil {
				return err
			}
			edited, err := vault.Edit(ctx, EncodeItem(rec, folderID, &a.Remote.Item))
			if err != nil {
				return err
			}
			return st.ApplyRemote(rec, itemID, formatRevision(edited.RevisionDate))
		}
		if rec.DeletedAt != nil {
			rec.Value = nil
		} else {
			cipher, err := snakecrypto.Encrypt(accessKey, rec.Value)
			if err != nil {
				return err
			}
			rec.Value = cipher
		}
		if a.Restamp {
			// Write snake's fields back so other machines see the edit time.
			plain := a.Remote.SecretRecord
			edited, err := vault.Edit(ctx, EncodeItem(plain, folderID, &a.Remote.Item))
			if err != nil {
				return err
			}
			revision = formatRevision(edited.RevisionDate)
		}
		return st.ApplyRemote(rec, itemID, revision)

	case PushCreate:
		created, err := vault.Create(ctx, EncodeItem(a.Local.SecretRecord, folderID, nil))
		if err != nil {
			return err
		}
		return st.SetSyncMeta(a.Namespace, a.Key, created.ID, formatRevision(created.RevisionDate), a.Local.EffectiveTimestamp())

	case PushUpdate, PushDelete:
		edited, err := vault.Edit(ctx, EncodeItem(a.Local.SecretRecord, folderID, &a.Remote.Item))
		if err != nil {
			return err
		}
		return st.SetSyncMeta(a.Namespace, a.Key, edited.ID, formatRevision(edited.RevisionDate), a.Local.EffectiveTimestamp())

	case Link, Refresh:
		itemID, revision := a.Local.BWItemID, a.Local.BWRevision
		if a.Remote != nil {
			itemID, revision = a.Remote.ItemID, a.Remote.Revision
		}
		return st.SetSyncMeta(a.Namespace, a.Key, itemID, revision, a.Local.EffectiveTimestamp())

	case DeleteDuplicate:
		return vault.Delete(ctx, a.Remote.ItemID)
	}
	return nil
}
