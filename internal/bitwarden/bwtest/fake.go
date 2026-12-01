// Package bwtest provides an in-memory bitwarden.Vault for tests. It never
// touches a real vault.
package bwtest

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"snake/internal/bitwarden"
)

// FakeVault is an in-memory bitwarden.Vault.
type FakeVault struct {
	mu      sync.Mutex
	folders map[string]string // name -> id
	items   map[string]bitwarden.Item
	nextID  int
	clock   time.Time

	// Fail, if set, is consulted before every operation; a non-nil error
	// is returned instead of performing it. op is "sync", "list", "trash",
	// "create", "edit", "delete" or "folder"; name is the item name if any.
	Fail func(op, name string) error

	// Writes counts create/edit/delete calls.
	Writes int

	// StatusValue is what Status reports; "unlocked" if empty.
	StatusValue string

	// ResponseSkew, if non-zero, is added to the RevisionDate returned by
	// Create/Edit (but not stored), mimicking bw reporting a revision that
	// later list output disagrees with.
	ResponseSkew time.Duration
}

var _ bitwarden.Vault = (*FakeVault)(nil)

func New() *FakeVault {
	return &FakeVault{
		folders: map[string]string{},
		items:   map[string]bitwarden.Item{},
		clock:   time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}
}

func (f *FakeVault) fail(op, name string) error {
	if f.Fail != nil {
		return f.Fail(op, name)
	}
	return nil
}

func (f *FakeVault) tick() time.Time {
	f.clock = f.clock.Add(time.Second)
	return f.clock
}

// roundTrip passes an item through JSON as the real CLI would.
func roundTrip(it bitwarden.Item) bitwarden.Item {
	data, err := json.Marshal(it)
	if err != nil {
		panic(err)
	}
	var out bitwarden.Item
	if err := json.Unmarshal(data, &out); err != nil {
		panic(err)
	}
	out.RevisionDate = it.RevisionDate
	out.DeletedDate = it.DeletedDate
	return out
}

func (f *FakeVault) Sync(ctx context.Context) error { return f.fail("sync", "") }

// Status mimics `bw status`.
func (f *FakeVault) Status(ctx context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("status", ""); err != nil {
		return "", err
	}
	if f.StatusValue == "" {
		return bitwarden.StatusUnlocked, nil
	}
	return f.StatusValue, nil
}

func (f *FakeVault) EnsureFolder(ctx context.Context, name string, create bool) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("folder", name); err != nil {
		return "", err
	}
	if id, ok := f.folders[name]; ok {
		return id, nil
	}
	if !create {
		return "", nil
	}
	f.nextID++
	id := fmt.Sprintf("folder-%d", f.nextID)
	f.folders[name] = id
	return id, nil
}

func (f *FakeVault) list(folderID string, trashed bool) []bitwarden.Item {
	var out []bitwarden.Item
	for _, it := range f.items {
		if it.FolderID == folderID && (it.DeletedDate != nil) == trashed {
			out = append(out, roundTrip(it))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (f *FakeVault) ListItems(ctx context.Context, folderID string) ([]bitwarden.Item, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("list", ""); err != nil {
		return nil, err
	}
	return f.list(folderID, false), nil
}

func (f *FakeVault) ListTrash(ctx context.Context, folderID string) ([]bitwarden.Item, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("trash", ""); err != nil {
		return nil, err
	}
	return f.list(folderID, true), nil
}

func (f *FakeVault) Create(ctx context.Context, item bitwarden.Item) (bitwarden.Item, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("create", item.Name); err != nil {
		return bitwarden.Item{}, err
	}
	if err := bitwarden.CheckNoteSize(item.Name, item.Notes); err != nil {
		return bitwarden.Item{}, err
	}
	f.Writes++
	f.nextID++
	item.ID = fmt.Sprintf("item-%03d", f.nextID)
	item.Type = bitwarden.TypeSecureNote
	item.RevisionDate = f.tick()
	item.DeletedDate = nil
	f.items[item.ID] = roundTrip(item)
	resp := roundTrip(item)
	resp.RevisionDate = resp.RevisionDate.Add(f.ResponseSkew)
	return resp, nil
}

func (f *FakeVault) Edit(ctx context.Context, item bitwarden.Item) (bitwarden.Item, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail("edit", item.Name); err != nil {
		return bitwarden.Item{}, err
	}
	existing, ok := f.items[item.ID]
	if !ok {
		return bitwarden.Item{}, fmt.Errorf("item %s not found", item.ID)
	}
	// Editing never changes trash state; that takes Delete/Restore.
	item.DeletedDate = existing.DeletedDate
	if err := bitwarden.CheckNoteSize(item.Name, item.Notes); err != nil {
		return bitwarden.Item{}, err
	}
	f.Writes++
	item.RevisionDate = f.tick()
	f.items[item.ID] = roundTrip(item)
	resp := roundTrip(item)
	resp.RevisionDate = resp.RevisionDate.Add(f.ResponseSkew)
	return resp, nil
}

func (f *FakeVault) Delete(ctx context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	it, ok := f.items[id]
	if !ok {
		return fmt.Errorf("item %s not found", id)
	}
	if err := f.fail("delete", it.Name); err != nil {
		return err
	}
	f.Writes++
	now := f.tick()
	it.DeletedDate = &now
	it.RevisionDate = now
	f.items[id] = it
	return nil
}

func (f *FakeVault) Restore(ctx context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	it, ok := f.items[id]
	if !ok {
		return fmt.Errorf("item %s not found", id)
	}
	if err := f.fail("restore", it.Name); err != nil {
		return err
	}
	f.Writes++
	it.DeletedDate = nil
	it.RevisionDate = f.tick()
	f.items[id] = it
	return nil
}

// --- test helpers that simulate edits made outside snake ---

// Put stores an item directly (as if created by another client) and returns it.
func (f *FakeVault) Put(item bitwarden.Item) bitwarden.Item {
	f.mu.Lock()
	defer f.mu.Unlock()
	if item.ID == "" {
		f.nextID++
		item.ID = fmt.Sprintf("item-%03d", f.nextID)
	}
	item.RevisionDate = f.tick()
	f.items[item.ID] = roundTrip(item)
	return f.items[item.ID]
}

// Get returns an item by id.
func (f *FakeVault) Get(id string) (bitwarden.Item, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	it, ok := f.items[id]
	return it, ok
}

// Purge removes an item entirely (as if permanently deleted / trash emptied).
func (f *FakeVault) Purge(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.items, id)
}

// All returns every item, trashed or not, sorted by id.
func (f *FakeVault) All() []bitwarden.Item {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []bitwarden.Item
	for _, it := range f.items {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Advance moves the fake revision clock forward.
func (f *FakeVault) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clock = f.clock.Add(d)
}
