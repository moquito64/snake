package syncer

import (
	"bytes"
	"encoding/json"
	"testing"

	"snake/internal/bitwarden"
	"snake/internal/store"
)

func TestCodecRoundTrip(t *testing.T) {
	deleted := int64(42)
	cases := []struct {
		name     string
		rec      store.SecretRecord
		encoding string
	}{
		{"text", store.SecretRecord{Value: []byte("héllo\n\tworld 猫"), ContentType: "text/plain"}, EncodingText},
		{"crlf", store.SecretRecord{Value: []byte("a\r\nb"), ContentType: "text/plain"}, EncodingBase64},
		{"binary", store.SecretRecord{Value: []byte{0, 0xff, 0x10}, ContentType: "image/png"}, EncodingBase64},
		{"empty", store.SecretRecord{Value: []byte{}, ContentType: "text/plain"}, EncodingText},
		{"tombstone", store.SecretRecord{DeletedAt: &deleted, ContentType: "text/plain"}, EncodingText},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := tc.rec
			rec.Namespace, rec.Key, rec.UpdatedAt = "work", "a/b@c", 1234
			it := EncodeItem(rec, "folder", nil)
			if it.Field(FieldEncoding) != tc.encoding {
				t.Fatalf("encoding = %q", it.Field(FieldEncoding))
			}
			// Through JSON, as the CLI would send and receive it.
			data, err := json.Marshal(it)
			if err != nil {
				t.Fatal(err)
			}
			var back bitwarden.Item
			if err := json.Unmarshal(data, &back); err != nil {
				t.Fatal(err)
			}
			if !IsSnakeItem(back) {
				t.Fatal("not recognized as a snake item")
			}
			got, err := DecodeItem(back)
			if err != nil {
				t.Fatal(err)
			}
			if got.Namespace != "work" || got.Key != "a/b@c" || got.UpdatedAt != 1234 || got.ContentType != rec.ContentType {
				t.Fatalf("metadata mismatch: %+v", got.SecretRecord)
			}
			if (got.DeletedAt == nil) != (rec.DeletedAt == nil) {
				t.Fatalf("deleted mismatch")
			}
			if rec.DeletedAt == nil && !bytes.Equal(got.Value, rec.Value) {
				t.Fatalf("value = %q, want %q", got.Value, rec.Value)
			}
		})
	}
}
