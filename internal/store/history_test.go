package store

import (
	"errors"
	"fmt"
	"testing"
)

func TestHistoryRecordsEveryReplacedValue(t *testing.T) {
	st := openTemp(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.UpsertSecret("default", "k", []byte("v1"), 100, ""))
	must(st.UpsertSecret("default", "k", []byte("v2"), 200, ""))
	must(st.ApplyRemote(SecretRecord{Namespace: "default", Key: "k", Value: []byte("v3"), UpdatedAt: 300}, "id", "rev"))
	must(st.SoftDeleteSecret("default", "k", 400))
	must(st.SoftDeleteSecret("default", "k", 500)) // already deleted: nothing new to archive

	h, err := st.ListHistory("default", "k")
	must(err)
	got := ""
	for _, e := range h {
		got += fmt.Sprintf("%s:%s@%d ", e.Value, e.Reason, e.UpdatedAt)
	}
	if want := "v3:delete@300 v2:sync@200 v1:set@100 "; got != want {
		t.Fatalf("history = %q, want %q", got, want)
	}

	// Restore version 1 (the deleted value): comes back as a new write.
	e, err := st.RestoreSecret("default", "k", 1, 600)
	must(err)
	if string(e.Value) != "v3" {
		t.Fatalf("restored %q", e.Value)
	}
	rec, err := st.GetActiveSecret("default", "k")
	must(err)
	if string(rec.Value) != "v3" || rec.UpdatedAt != 600 {
		t.Fatalf("after restore: %+v", rec)
	}
	if _, err := st.HistoryVersion("default", "k", 99); err == nil {
		t.Fatal("expected out-of-range error")
	}

	// Purge forgets history too.
	must(st.PurgeSecret("default", "k"))
	if h, _ := st.ListHistory("default", "k"); len(h) != 0 {
		t.Fatalf("purge left history: %d", len(h))
	}
	if _, err := st.RestoreSecret("default", "k", 1, 700); err == nil {
		t.Fatal("restore after purge should fail")
	}
	if err := st.SoftDeleteSecret("default", "missing", 1); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("delete missing: %v", err)
	}
}

func TestHistoryIsCapped(t *testing.T) {
	st := openTemp(t)
	for i := 0; i < HistoryLimit+5; i++ {
		if err := st.UpsertSecret("default", "k", []byte(fmt.Sprint(i)), int64(i), ""); err != nil {
			t.Fatal(err)
		}
	}
	h, _ := st.ListHistory("default", "k")
	if len(h) != HistoryLimit || string(h[0].Value) != fmt.Sprint(HistoryLimit+3) {
		t.Fatalf("len %d, newest %q", len(h), h[0].Value)
	}
}
