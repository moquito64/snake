package syncer

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"snake/internal/bitwarden"
	"snake/internal/bitwarden/bwtest"
	snakecrypto "snake/internal/crypto"
	"snake/internal/store"
)

// device is one machine: its own store and access key.
type device struct {
	t   *testing.T
	st  *store.Store
	key []byte
}

func newDevice(t *testing.T) *device {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	key, err := snakecrypto.RandomKey()
	if err != nil {
		t.Fatal(err)
	}
	return &device{t: t, st: st, key: key}
}

func (d *device) set(ns, key, value string, ts int64) {
	d.t.Helper()
	d.setCT(ns, key, []byte(value), "text/plain", ts)
}

func (d *device) setCT(ns, key string, value []byte, ct string, ts int64) {
	d.t.Helper()
	cipher, err := snakecrypto.Encrypt(d.key, value)
	if err != nil {
		d.t.Fatal(err)
	}
	if err := d.st.UpsertSecret(ns, key, cipher, ts, ct); err != nil {
		d.t.Fatal(err)
	}
}

func (d *device) del(ns, key string, ts int64) {
	d.t.Helper()
	if err := d.st.SoftDeleteSecret(ns, key, ts); err != nil {
		d.t.Fatal(err)
	}
}

// get returns the plaintext value, or "<deleted>" / "<missing>".
func (d *device) get(ns, key string) string {
	d.t.Helper()
	rec, err := d.st.GetSecret(ns, key)
	if errors.Is(err, store.ErrSecretNotFound) {
		return "<missing>"
	}
	if err != nil {
		d.t.Fatal(err)
	}
	if rec.DeletedAt != nil {
		return "<deleted>"
	}
	plain, err := snakecrypto.Decrypt(d.key, rec.Value)
	if err != nil {
		d.t.Fatal(err)
	}
	return string(plain)
}

func (d *device) sync(v bitwarden.Vault, mod ...func(*Options)) *Report {
	d.t.Helper()
	opts := Options{Folder: "snake", ExcludeNamespaces: []string{"clip"}}
	for _, m := range mod {
		m(&opts)
	}
	r, err := Run(context.Background(), d.st, v, d.key, opts)
	if err != nil {
		d.t.Fatal(err)
	}
	for _, a := range r.Failed() {
		d.t.Logf("failed: %s %s: %v", a.Kind, store.FormatKey(a.Namespace, a.Key), a.Err)
	}
	return r
}

func dryRun(o *Options) { o.DryRun = true }
func force(o *Options)  { o.Force = true }

func kinds(r *Report) map[string]Kind {
	out := map[string]Kind{}
	for _, a := range r.Actions {
		k := store.FormatKey(a.Namespace, a.Key)
		if a.Kind == DeleteDuplicate {
			k += "#dup"
		}
		out[k] = a.Kind
	}
	return out
}

func expectKinds(t *testing.T, r *Report, want map[string]Kind) {
	t.Helper()
	got := kinds(r)
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %q, want %q (all: %v)", k, got[k], w, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d actions %v, want %d", len(got), got, len(want))
	}
}

func liveItems(v *bwtest.FakeVault) []bitwarden.Item {
	var out []bitwarden.Item
	for _, it := range v.All() {
		if it.DeletedDate == nil {
			out = append(out, it)
		}
	}
	return out
}

func findItem(t *testing.T, v *bwtest.FakeVault, ns, key string) bitwarden.Item {
	t.Helper()
	for _, it := range liveItems(v) {
		if it.Field(FieldDB) == ns && it.Field(FieldKey) == key {
			return it
		}
	}
	t.Fatalf("no item for %s/%s", ns, key)
	return bitwarden.Item{}
}

func TestInitialPushThenNoop(t *testing.T) {
	v := bwtest.New()
	a := newDevice(t)
	a.set("default", "kitty", "meow\nline2", 1000)
	a.setCT("default", "pic", []byte{0x89, 'P', 'N', 'G', 0, 1, 2}, "image/png", 1001)
	a.set("work", "gone", "x", 1002)
	a.del("work", "gone", 1003)
	a.set("clip", "latest", "clipboard", 1004)
	a.set("default", "user@example.com", "at-sign key", 1005)

	r := a.sync(v)
	expectKinds(t, r, map[string]Kind{
		"kitty": PushCreate, "pic": PushCreate, "gone@work": PushCreate, `user\@example.com`: PushCreate,
	})
	if len(r.Failed()) != 0 {
		t.Fatal("unexpected failures")
	}
	if n := len(liveItems(v)); n != 4 {
		t.Fatalf("vault has %d items, want 4 (clip excluded)", n)
	}

	kitty := findItem(t, v, "default", "kitty")
	if kitty.Name != "snake/default/kitty" || kitty.Notes != "meow\nline2" || kitty.Field(FieldEncoding) != EncodingText ||
		kitty.Field(FieldUpdatedAt) != "1000" || kitty.Field(FieldDeletedAt) != "" || kitty.FolderID == "" {
		t.Fatalf("kitty item: %+v", kitty)
	}
	pic := findItem(t, v, "default", "pic")
	if pic.Field(FieldEncoding) != EncodingBase64 || pic.Field(FieldContentType) != "image/png" || pic.Notes != "iVBORwABAg==" {
		t.Fatalf("pic item: %+v", pic)
	}
	gone := findItem(t, v, "work", "gone")
	if gone.Notes != "" || gone.Field(FieldDeletedAt) != "1003" {
		t.Fatalf("tombstone item: %+v", gone)
	}

	writes := v.Writes
	r = a.sync(v)
	if r.Count(Noop) != 4 || v.Writes != writes {
		t.Fatalf("second sync should be all noop: %v, writes %d->%d", kinds(r), writes, v.Writes)
	}
	recs, _ := a.st.ListSyncRecords()
	for _, rec := range recs {
		if rec.Namespace != "clip" && (rec.Pending() || rec.BWItemID == "") {
			t.Errorf("%s not marked synced: %+v", rec.Key, rec)
		}
	}
	if last, _ := a.st.LastSyncAt(); last == 0 {
		t.Fatal("last sync time not recorded")
	}
}

func TestSecondDevicePullsAndConverges(t *testing.T) {
	v := bwtest.New()
	a, b := newDevice(t), newDevice(t)
	a.set("default", "kitty", "meow", 1000)
	a.setCT("default", "pic", []byte{0, 1, 2, 255}, "application/octet-stream", 1001)
	a.set("work", "gone", "x", 1002)
	a.del("work", "gone", 1003)
	a.sync(v)

	r := b.sync(v)
	expectKinds(t, r, map[string]Kind{"kitty": PullCreate, "pic": PullCreate, "gone@work": PullCreate})
	if b.get("default", "kitty") != "meow" || b.get("default", "pic") != "\x00\x01\x02\xff" || b.get("work", "gone") != "<deleted>" {
		t.Fatal("pulled values wrong")
	}
	rec, _ := b.st.GetSecret("default", "pic")
	if rec.ContentType != "application/octet-stream" {
		t.Fatalf("content type = %q", rec.ContentType)
	}

	// Update on B, delete on A (different keys), both propagate.
	b.set("default", "kitty", "purr", 2000)
	a.del("default", "pic", 2001)
	expectKinds(t, b.sync(v), map[string]Kind{"kitty": PushUpdate, "pic": Noop, "gone@work": Noop})
	expectKinds(t, a.sync(v), map[string]Kind{"kitty": PullUpdate, "pic": PushDelete, "gone@work": Noop})
	expectKinds(t, b.sync(v), map[string]Kind{"kitty": Noop, "pic": PullDelete, "gone@work": Noop})
	if a.get("default", "kitty") != "purr" || b.get("default", "pic") != "<deleted>" {
		t.Fatal("did not converge")
	}
	// Resurrect after delete: newer set wins over tombstone.
	b.set("default", "pic", "back", 3000)
	b.sync(v)
	a.sync(v)
	if a.get("default", "pic") != "back" {
		t.Fatalf("resurrection not pulled: %q", a.get("default", "pic"))
	}
}

func TestNewerLocalBeatsOlderRemoteAndForce(t *testing.T) {
	v := bwtest.New()
	a, b := newDevice(t), newDevice(t)
	a.set("default", "k", "old", 1000)
	a.sync(v)
	b.sync(v)
	b.set("default", "k", "remote-new", 2000)
	b.sync(v)
	a.set("default", "k", "local-newest", 3000)
	expectKinds(t, a.sync(v, dryRun), map[string]Kind{"k": PushUpdate})

	// --force takes Bitwarden's copy even though local is newer.
	expectKinds(t, a.sync(v, force), map[string]Kind{"k": PullUpdate})
	if a.get("default", "k") != "remote-new" {
		t.Fatalf("force did not apply remote: %q", a.get("default", "k"))
	}
}

func TestSameTimestampDifferentContentRemoteWins(t *testing.T) {
	v := bwtest.New()
	a, b := newDevice(t), newDevice(t)
	a.set("default", "k", "from-a", 1000)
	a.sync(v)
	b.set("default", "k", "from-b", 1000)
	expectKinds(t, b.sync(v), map[string]Kind{"k": PullUpdate})
	if b.get("default", "k") != "from-a" {
		t.Fatal("tie should go to Bitwarden copy")
	}
}

func TestIdenticalExistingDataOnlyLinks(t *testing.T) {
	// Two machines that already share data (e.g. from the relay era) with
	// different timestamps: first sync should link, not rewrite.
	v := bwtest.New()
	a, b := newDevice(t), newDevice(t)
	a.set("default", "k", "same", 1000)
	b.set("default", "k", "same", 900)
	a.sync(v)
	writes := v.Writes
	expectKinds(t, b.sync(v), map[string]Kind{"k": Link})
	if v.Writes != writes {
		t.Fatal("link must not write to the vault")
	}
	expectKinds(t, b.sync(v), map[string]Kind{"k": Noop})
}

func TestConcurrentCreateDuplicatesResolved(t *testing.T) {
	v := bwtest.New()
	a, b := newDevice(t), newDevice(t)
	// Both machines create the same key before either has synced... but the
	// second one to sync sees the first's item, so force a real duplicate by
	// creating it behind snake's back.
	a.set("default", "k", "a-value", 1000)
	a.sync(v)
	first := findItem(t, v, "default", "k")
	dup := EncodeItem(store.SecretRecord{Namespace: "default", Key: "k", Value: []byte("b-value"), UpdatedAt: 2000}, first.FolderID, nil)
	dupItem := v.Put(dup)

	r := b.sync(v)
	expectKinds(t, r, map[string]Kind{"k": PullCreate, "k#dup": DeleteDuplicate})
	if b.get("default", "k") != "b-value" {
		t.Fatalf("newest duplicate should win: %q", b.get("default", "k"))
	}
	if it, _ := v.Get(first.ID); it.DeletedDate == nil {
		t.Fatal("older duplicate should be trashed")
	}
	if it, _ := v.Get(dupItem.ID); it.DeletedDate != nil {
		t.Fatal("winner must stay live")
	}
	// A was linked to the trashed item; it now follows the winner.
	r = a.sync(v)
	if a.get("default", "k") != "b-value" {
		t.Fatalf("a did not converge: %q (%v)", a.get("default", "k"), kinds(r))
	}
	expectKinds(t, a.sync(v), map[string]Kind{"k": Noop})
}

func TestEditInBitwardenUIIsPulledAndRestamped(t *testing.T) {
	v := bwtest.New()
	a, b := newDevice(t), newDevice(t)
	a.set("default", "k", "original", 1000)
	a.sync(v)
	b.sync(v)

	// Someone edits the note in the Bitwarden web vault: notes change,
	// snake_updated_at does not.
	v.Advance(1e12) // revision time far after 1000ms
	it := findItem(t, v, "default", "k")
	it.Notes = "edited in UI"
	v.Put(it)

	r := a.sync(v)
	expectKinds(t, r, map[string]Kind{"k": PullUpdate})
	if !r.Actions[0].Restamp || a.get("default", "k") != "edited in UI" {
		t.Fatalf("UI edit not pulled: %+v", r.Actions[0])
	}
	after := findItem(t, v, "default", "k")
	if ts, _ := strconv.ParseInt(after.Field(FieldUpdatedAt), 10, 64); ts <= 1000 {
		t.Fatalf("item not restamped: %s", after.Field(FieldUpdatedAt))
	}
	expectKinds(t, a.sync(v), map[string]Kind{"k": Noop})
	expectKinds(t, b.sync(v), map[string]Kind{"k": PullUpdate})
	if b.get("default", "k") != "edited in UI" {
		t.Fatal("b did not get UI edit")
	}

	// Metadata-only change (e.g. favorited): no content change → refresh.
	it = findItem(t, v, "default", "k")
	v.Put(it)
	expectKinds(t, a.sync(v), map[string]Kind{"k": Refresh})
	expectKinds(t, a.sync(v), map[string]Kind{"k": Noop})
}

func TestRevisionMismatchAfterPushIsQuiet(t *testing.T) {
	// bw create/edit may report a revision that the next bw list disagrees
	// with. The follow-up sync must not look like a change.
	v := bwtest.New()
	v.ResponseSkew = 1500 * time.Millisecond
	a := newDevice(t)
	a.set("default", "k", "v", 1000)
	a.sync(v)
	r := a.sync(v)
	expectKinds(t, r, map[string]Kind{"k": Refresh})
	if r.Count(Noop, Refresh) != 1 || v.Writes != 1 {
		t.Fatalf("expected a quiet refresh with no vault writes, got %v (writes %d)", kinds(r), v.Writes)
	}
	expectKinds(t, a.sync(v), map[string]Kind{"k": Noop})

	// Sub-millisecond differences are ignored entirely.
	v.ResponseSkew = 300 * time.Microsecond
	a.set("default", "k2", "v", 1000)
	a.sync(v)
	expectKinds(t, a.sync(v), map[string]Kind{"k": Noop, "k2": Noop})
}

func TestTrashedInBitwardenDeletesLocally(t *testing.T) {
	v := bwtest.New()
	a := newDevice(t)
	a.set("default", "k", "v", 1000)
	a.sync(v)
	it := findItem(t, v, "default", "k")
	v.Advance(1e12)
	if err := v.Delete(context.Background(), it.ID); err != nil {
		t.Fatal(err)
	}
	expectKinds(t, a.sync(v), map[string]Kind{"k": PullDelete})
	if a.get("default", "k") != "<deleted>" {
		t.Fatal("trash did not delete locally")
	}
	// The item is restored as a durable tombstone note.
	restored := findItem(t, v, "default", "k")
	if restored.ID != it.ID || restored.Field(FieldDeletedAt) == "" || restored.Notes != "" {
		t.Fatalf("expected tombstone note, got %+v", restored)
	}
	expectKinds(t, a.sync(v), map[string]Kind{"k": Noop})

	// A machine that syncs after Bitwarden purged its trash still sees the delete.
	b := newDevice(t)
	b.set("default", "k", "stale", 500)
	expectKinds(t, b.sync(v), map[string]Kind{"k": PullDelete})
	if b.get("default", "k") != "<deleted>" {
		t.Fatal("late machine resurrected a deleted secret")
	}
}

func TestPurgedItemIsRecreated(t *testing.T) {
	v := bwtest.New()
	a := newDevice(t)
	a.set("default", "k", "v", 1000)
	a.sync(v)
	old := findItem(t, v, "default", "k")
	v.Purge(old.ID)
	r := a.sync(v)
	expectKinds(t, r, map[string]Kind{"k": PushCreate})
	if !strings.Contains(r.Actions[0].Reason, "missing from Bitwarden") {
		t.Fatalf("reason = %q", r.Actions[0].Reason)
	}
	if findItem(t, v, "default", "k").ID == old.ID {
		t.Fatal("expected a new item")
	}
}

func TestTooLargeValueIsSkippedOthersSync(t *testing.T) {
	v := bwtest.New()
	a := newDevice(t)
	a.set("default", "big", strings.Repeat("x", bitwarden.MaxNoteBytes+1), 1000)
	a.setCT("default", "bigbin", make([]byte, 6000), "application/octet-stream", 1000) // base64 > limit
	a.set("default", "small", "ok", 1000)
	r := a.sync(v)
	expectKinds(t, r, map[string]Kind{"big": Error, "bigbin": Error, "small": PushCreate})
	var tl *bitwarden.TooLargeError
	if len(r.Failed()) != 2 || !errors.As(r.Failed()[0].Err, &tl) {
		t.Fatalf("failed = %+v", r.Failed())
	}
	if len(liveItems(v)) != 1 {
		t.Fatal("only the small value should be in the vault")
	}
	if ok, _ := a.st.IsSynced("default", "big"); ok {
		t.Fatal("big must stay unsynced")
	}
}

func TestVaultErrorOnOneItemDoesNotStopOthers(t *testing.T) {
	v := bwtest.New()
	v.Fail = func(op, name string) error {
		if op == "create" && name == "snake/default/bad" {
			return errors.New("boom")
		}
		return nil
	}
	a := newDevice(t)
	a.set("default", "bad", "1", 1000)
	a.set("default", "good", "2", 1000)
	r := a.sync(v)
	if f := r.Failed(); len(f) != 1 || f[0].Key != "bad" {
		t.Fatalf("failed = %+v", f)
	}
	if ok, _ := a.st.IsSynced("default", "good"); !ok {
		t.Fatal("good should be synced")
	}
	v.Fail = nil
	expectKinds(t, a.sync(v), map[string]Kind{"bad": PushCreate, "good": Noop})
}

func TestDryRunWritesNothing(t *testing.T) {
	v := bwtest.New()
	a := newDevice(t)
	a.set("default", "k", "v", 1000)
	r := a.sync(v, dryRun)
	if !r.FolderMissing {
		t.Fatal("dry run should report missing folder, not create it")
	}
	expectKinds(t, r, map[string]Kind{"k": PushCreate})
	if v.Writes != 0 || len(v.All()) != 0 {
		t.Fatal("dry run wrote to the vault")
	}
	if id, _ := v.EnsureFolder(context.Background(), "snake", false); id != "" {
		t.Fatal("dry run created the folder")
	}
	if ok, _ := a.st.IsSynced("default", "k"); ok {
		t.Fatal("dry run changed local sync state")
	}
	if last, _ := a.st.LastSyncAt(); last != 0 {
		t.Fatal("dry run recorded a sync time")
	}

	// With data on both sides, a dry run also leaves the store untouched.
	a.sync(v)
	b := newDevice(t)
	b.set("default", "k", "b-newer", 5000)
	expectKinds(t, b.sync(v, dryRun), map[string]Kind{"k": PushUpdate})
	if findItem(t, v, "default", "k").Notes != "v" {
		t.Fatal("dry run edited the vault")
	}
}

func TestUndecryptableLocalIsNotOverwritten(t *testing.T) {
	v := bwtest.New()
	a, b := newDevice(t), newDevice(t)
	a.set("default", "k", "remote", 2000)
	a.sync(v)
	// b holds a row encrypted with some other key.
	other := &device{t: t, st: b.st, key: make([]byte, 32)}
	other.set("default", "k", "unreadable", 1000)
	r := b.sync(v)
	expectKinds(t, r, map[string]Kind{"k": Error})
	rec, _ := b.st.GetSecret("default", "k")
	if _, err := snakecrypto.Decrypt(other.key, rec.Value); err != nil {
		t.Fatal("undecryptable row was modified")
	}
}

func TestMalformedItemsAreSkippedWithWarning(t *testing.T) {
	v := bwtest.New()
	a := newDevice(t)
	a.set("default", "k", "v", 1000)
	a.sync(v)
	folder := findItem(t, v, "default", "k").FolderID
	bad := bitwarden.Item{FolderID: folder, Type: bitwarden.TypeSecureNote, Name: "snake/default/bad"}
	bad.SetField(FieldDB, "default")
	bad.SetField(FieldKey, "bad")
	bad.SetField(FieldUpdatedAt, "not-a-number")
	v.Put(bad)
	v.Put(bitwarden.Item{FolderID: folder, Type: bitwarden.TypeSecureNote, Name: "my own note"})
	r := a.sync(v)
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "bad snake_updated_at") {
		t.Fatalf("warnings = %v", r.Warnings)
	}
	expectKinds(t, r, map[string]Kind{"k": Noop})
}

func TestClipNotSyncedUnlessIncluded(t *testing.T) {
	v := bwtest.New()
	a := newDevice(t)
	a.set("clip", "latest", "c", 1000)
	expectKinds(t, a.sync(v), map[string]Kind{})
	r := a.sync(v, func(o *Options) { o.ExcludeNamespaces = nil })
	expectKinds(t, r, map[string]Kind{"latest@clip": PushCreate})
}

func TestOverwrittenUnsyncedLocalChangeIsKeptInHistory(t *testing.T) {
	v := bwtest.New()
	a, b := newDevice(t), newDevice(t)
	a.set("default", "k", "base", 1000)
	a.sync(v)
	b.sync(v)
	a.set("default", "k", "a-unpushed", 2000) // not synced yet
	b.set("default", "k", "b-newer", 3000)
	b.sync(v)

	r := a.sync(v)
	expectKinds(t, r, map[string]Kind{"k": PullUpdate})
	if !strings.Contains(r.Actions[0].Reason, "snake history") {
		t.Fatalf("reason should point at history: %q", r.Actions[0].Reason)
	}
	h, err := a.st.ListHistory("default", "k")
	if err != nil || len(h) == 0 {
		t.Fatalf("history: %v %v", h, err)
	}
	plain, _ := snakecrypto.Decrypt(a.key, h[0].Value)
	if string(plain) != "a-unpushed" || h[0].Reason != store.HistorySync {
		t.Fatalf("lost value not in history: %q (%s)", plain, h[0].Reason)
	}
}
