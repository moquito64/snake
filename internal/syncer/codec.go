package syncer

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"snake/internal/bitwarden"
	"snake/internal/store"
)

// Custom field names on snake's Bitwarden items.
const (
	FieldDB          = "snake_db"
	FieldKey         = "snake_key"
	FieldContentType = "snake_content_type"
	FieldEncoding    = "snake_encoding"
	FieldUpdatedAt   = "snake_updated_at"
	FieldDeletedAt   = "snake_deleted_at"

	EncodingText   = "text"
	EncodingBase64 = "base64"
)

// RemoteRecord is a snake record decoded from a Bitwarden item. Value is
// plaintext.
type RemoteRecord struct {
	store.SecretRecord
	ItemID       string
	Revision     string // RevisionDate as RFC3339Nano, compared verbatim
	RevisionTime int64  // RevisionDate in unix millis
	TrashedAt    int64  // unix millis; non-zero only for items in the trash
	Item         bitwarden.Item
}

// ItemName is the display name of a record's Bitwarden item. Identity comes
// from the custom fields, so the name is informational only.
func ItemName(namespace, key string) string {
	return "snake/" + namespace + "/" + key
}

// IsSnakeItem reports whether a vault item was written by snake.
func IsSnakeItem(it bitwarden.Item) bool {
	return it.Type == bitwarden.TypeSecureNote && it.Field(FieldDB) != "" && it.Field(FieldKey) != ""
}

// DecodeItem converts a snake item into a RemoteRecord.
func DecodeItem(it bitwarden.Item) (RemoteRecord, error) {
	rec := RemoteRecord{
		ItemID:       it.ID,
		Revision:     formatRevision(it.RevisionDate),
		RevisionTime: it.RevisionDate.UnixMilli(),
		Item:         it,
	}
	if it.DeletedDate != nil {
		rec.TrashedAt = it.DeletedDate.UnixMilli()
	}
	rec.Namespace = it.Field(FieldDB)
	rec.Key = it.Field(FieldKey)
	if rec.Namespace == "" || rec.Key == "" {
		return rec, fmt.Errorf("item %s (%s): missing %s/%s fields", it.ID, it.Name, FieldDB, FieldKey)
	}
	rec.ContentType = it.Field(FieldContentType)
	if rec.ContentType == "" {
		rec.ContentType = "text/plain"
	}
	updated, err := strconv.ParseInt(it.Field(FieldUpdatedAt), 10, 64)
	if err != nil {
		return rec, fmt.Errorf("item %s (%s): bad %s: %w", it.ID, it.Name, FieldUpdatedAt, err)
	}
	rec.UpdatedAt = updated
	if raw := strings.TrimSpace(it.Field(FieldDeletedAt)); raw != "" {
		deleted, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return rec, fmt.Errorf("item %s (%s): bad %s: %w", it.ID, it.Name, FieldDeletedAt, err)
		}
		rec.DeletedAt = &deleted
		return rec, nil
	}
	switch enc := it.Field(FieldEncoding); enc {
	case "", EncodingText:
		rec.Value = []byte(it.Notes)
	case EncodingBase64:
		rec.Value, err = base64.StdEncoding.DecodeString(strings.TrimSpace(it.Notes))
		if err != nil {
			return rec, fmt.Errorf("item %s (%s): bad base64 notes: %w", it.ID, it.Name, err)
		}
	default:
		return rec, fmt.Errorf("item %s (%s): unknown %s %q", it.ID, it.Name, FieldEncoding, enc)
	}
	return rec, nil
}

// EncodeItem builds the Bitwarden item for a plaintext record. When base is
// non-nil (an existing item) its other attributes are preserved.
func EncodeItem(rec store.SecretRecord, folderID string, base *bitwarden.Item) bitwarden.Item {
	var it bitwarden.Item
	if base != nil {
		it = *base
	}
	it.Type = bitwarden.TypeSecureNote
	it.FolderID = folderID
	it.Name = ItemName(rec.Namespace, rec.Key)
	notes, encoding := encodeNotes(rec)
	it.Notes = notes
	contentType := rec.ContentType
	if contentType == "" {
		contentType = "text/plain"
	}
	deleted := ""
	if rec.DeletedAt != nil {
		deleted = strconv.FormatInt(*rec.DeletedAt, 10)
	}
	it.SetField(FieldDB, rec.Namespace)
	it.SetField(FieldKey, rec.Key)
	it.SetField(FieldContentType, contentType)
	it.SetField(FieldEncoding, encoding)
	it.SetField(FieldUpdatedAt, strconv.FormatInt(rec.UpdatedAt, 10))
	it.SetField(FieldDeletedAt, deleted)
	return it
}

// encodeNotes stores printable text as-is and everything else as base64.
// Carriage returns are base64'd too, since editors may normalize line endings.
func encodeNotes(rec store.SecretRecord) (string, string) {
	if rec.DeletedAt != nil {
		return "", EncodingText
	}
	if store.IsPrintableText(rec.Value) && !strings.ContainsRune(string(rec.Value), '\r') {
		return string(rec.Value), EncodingText
	}
	return base64.StdEncoding.EncodeToString(rec.Value), EncodingBase64
}

func formatRevision(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	// Millisecond precision: bw's create/edit output and later list output
	// do not always agree on sub-millisecond digits.
	return t.UTC().Truncate(time.Millisecond).Format(time.RFC3339Nano)
}
