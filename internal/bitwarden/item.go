// Package bitwarden wraps the Bitwarden CLI (`bw`) behind the Vault
// interface used by snake's sync engine.
package bitwarden

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// Vault is the subset of Bitwarden operations snake sync needs. The real
// implementation is *CLI; tests use bwtest.FakeVault.
type Vault interface {
	// Sync pulls the latest vault data from the server (`bw sync`).
	Sync(ctx context.Context) error
	// EnsureFolder returns the id of the folder with this exact name. When it
	// does not exist it is created if create is true; otherwise "" is returned.
	EnsureFolder(ctx context.Context, name string, create bool) (string, error)
	// ListItems returns all non-deleted items in a folder, in one call.
	ListItems(ctx context.Context, folderID string) ([]Item, error)
	// ListTrash returns soft-deleted (trashed) items in a folder.
	ListTrash(ctx context.Context, folderID string) ([]Item, error)
	Create(ctx context.Context, item Item) (Item, error)
	Edit(ctx context.Context, item Item) (Item, error)
	// Delete moves an item to the trash.
	Delete(ctx context.Context, id string) error
	// Restore moves an item out of the trash.
	Restore(ctx context.Context, id string) error
}

const (
	TypeSecureNote = 2

	FieldTypeText   = 0
	FieldTypeHidden = 1
)

// Field is a Bitwarden custom field.
type Field struct {
	Name     string  `json:"name"`
	Value    *string `json:"value"`
	Type     int     `json:"type"`
	LinkedID *int    `json:"linkedId"`
}

// Item is a Bitwarden vault item. Only the attributes snake uses are
// exposed; everything else round-trips untouched through raw on Edit.
type Item struct {
	ID           string
	FolderID     string
	Type         int
	Name         string
	Notes        string
	Fields       []Field
	RevisionDate time.Time
	DeletedDate  *time.Time

	raw map[string]json.RawMessage
}

// Field returns the value of the named custom field, or "".
func (it Item) Field(name string) string {
	for _, f := range it.Fields {
		if f.Name == name && f.Value != nil {
			return *f.Value
		}
	}
	return ""
}

// SetField sets (or adds) a hidden custom field.
func (it *Item) SetField(name, value string) {
	v := value
	for i := range it.Fields {
		if it.Fields[i].Name == name {
			it.Fields[i].Value = &v
			return
		}
	}
	it.Fields = append(it.Fields, Field{Name: name, Value: &v, Type: FieldTypeHidden})
}

type itemJSON struct {
	ID           string     `json:"id"`
	FolderID     *string    `json:"folderId"`
	Type         int        `json:"type"`
	Name         string     `json:"name"`
	Notes        *string    `json:"notes"`
	Fields       []Field    `json:"fields"`
	RevisionDate time.Time  `json:"revisionDate"`
	DeletedDate  *time.Time `json:"deletedDate"`
}

func (it *Item) UnmarshalJSON(data []byte) error {
	var parsed itemJSON
	if err := json.Unmarshal(data, &parsed); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*it = Item{
		ID:           parsed.ID,
		Type:         parsed.Type,
		Name:         parsed.Name,
		Fields:       parsed.Fields,
		RevisionDate: parsed.RevisionDate,
		DeletedDate:  parsed.DeletedDate,
		raw:          raw,
	}
	if parsed.FolderID != nil {
		it.FolderID = *parsed.FolderID
	}
	if parsed.Notes != nil {
		it.Notes = *parsed.Notes
	}
	return nil
}

// MarshalJSON produces the JSON `bw create item` / `bw edit item` expects.
// For items read from the vault, unknown attributes are preserved.
func (it Item) MarshalJSON() ([]byte, error) {
	out := map[string]any{}
	for k, v := range it.raw {
		out[k] = v
	}
	// Server-managed timestamps are never sent back.
	delete(out, "revisionDate")
	delete(out, "deletedDate")
	if it.raw == nil {
		// New secure note template.
		out["type"] = TypeSecureNote
		out["secureNote"] = map[string]int{"type": 0}
		out["favorite"] = false
		out["reprompt"] = 0
		out["organizationId"] = nil
		out["collectionIds"] = []string{}
		out["login"] = nil
		out["card"] = nil
		out["identity"] = nil
	}
	if it.ID != "" {
		out["id"] = it.ID
	}
	if it.FolderID != "" {
		out["folderId"] = it.FolderID
	} else {
		out["folderId"] = nil
	}
	out["name"] = it.Name
	out["notes"] = it.Notes
	fields := it.Fields
	if fields == nil {
		fields = []Field{}
	}
	out["fields"] = fields
	return json.Marshal(out)
}

// MaxNoteBytes is the largest plaintext note Bitwarden accepts. Notes are
// limited to 10,000 characters *after* encryption, and an encrypted string is
// "2." + b64(16-byte IV) + "|" + b64(AES-CBC ciphertext) + "|" + b64(32-byte MAC).
const MaxNoteBytes = 7439

const maxEncryptedChars = 10000

// EncryptedNoteLen returns the length of the Bitwarden encrypted-string form
// of a plaintext of n bytes.
func EncryptedNoteLen(n int) int {
	ct := (n/16 + 1) * 16 // PKCS#7 always adds 1..16 bytes
	b64 := func(l int) int { return 4 * ((l + 2) / 3) }
	return len("2.") + b64(16) + 1 + b64(ct) + 1 + b64(32)
}

// TooLargeError reports a note that does not fit in a Bitwarden note.
type TooLargeError struct {
	Name string
	Size int
}

func (e *TooLargeError) Error() string {
	return fmt.Sprintf("%s is %s as a note; Bitwarden notes hold at most %s (attachments are not supported yet)",
		e.Name, humanBytes(e.Size), humanBytes(MaxNoteBytes))
}

// CheckNoteSize returns a *TooLargeError if notes would exceed the limit.
func CheckNoteSize(name, notes string) error {
	if EncryptedNoteLen(len(notes)) > maxEncryptedChars {
		return &TooLargeError{Name: name, Size: len(notes)}
	}
	return nil
}

func humanBytes(n int) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f KB", float64(n)/1024)
}
