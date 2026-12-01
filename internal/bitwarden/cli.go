package bitwarden

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"
)

// CLI implements Vault by running the `bw` binary. Secrets never appear in
// argv: item JSON is piped via stdin and passwords/sessions travel only in
// the child's environment.
type CLI struct {
	Bin     string // path to bw; "bw" if empty
	Session string // BW_SESSION for child processes
}

var _ Vault = (*CLI)(nil)

func (c *CLI) bin() string {
	if c.Bin == "" {
		return "bw"
	}
	return c.Bin
}

// run executes bw with the given args. extraEnv entries are added to the
// child's environment only.
func (c *CLI) run(ctx context.Context, stdin []byte, extraEnv []string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.bin(), append([]string{"--nointeraction"}, args...)...)
	env := make([]string, 0, len(os.Environ())+len(extraEnv)+1)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "BW_SESSION=") {
			env = append(env, kv)
		}
	}
	if c.Session != "" {
		env = append(env, "BW_SESSION="+c.Session)
	}
	cmd.Env = append(env, extraEnv...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		var execErr *exec.Error
		if errors.As(err, &execErr) || errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("bitwarden CLI not found (%s): install it from https://bitwarden.com/help/cli/", c.bin())
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("bw %s: %s", args[0], msg)
	}
	return stdout.Bytes(), nil
}

func encodeJSON(v any) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	out := make([]byte, base64.StdEncoding.EncodedLen(len(data)))
	base64.StdEncoding.Encode(out, data)
	return out, nil
}

func (c *CLI) Sync(ctx context.Context) error {
	_, err := c.run(ctx, nil, nil, "sync")
	return err
}

type folder struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (c *CLI) EnsureFolder(ctx context.Context, name string, create bool) (string, error) {
	out, err := c.run(ctx, nil, nil, "list", "folders", "--search", name)
	if err != nil {
		return "", err
	}
	var folders []folder
	if err := json.Unmarshal(out, &folders); err != nil {
		return "", fmt.Errorf("bw list folders: unexpected output: %w", err)
	}
	for _, f := range folders {
		if f.Name == name && f.ID != "" {
			return f.ID, nil
		}
	}
	if !create {
		return "", nil
	}
	payload, err := encodeJSON(map[string]string{"name": name})
	if err != nil {
		return "", err
	}
	out, err = c.run(ctx, payload, nil, "create", "folder")
	if err != nil {
		return "", err
	}
	var created folder
	if err := json.Unmarshal(out, &created); err != nil || created.ID == "" {
		return "", fmt.Errorf("bw create folder: unexpected output")
	}
	return created.ID, nil
}

func (c *CLI) listItems(ctx context.Context, args ...string) ([]Item, error) {
	out, err := c.run(ctx, nil, nil, append([]string{"list", "items"}, args...)...)
	if err != nil {
		return nil, err
	}
	var items []Item
	if err := json.Unmarshal(out, &items); err != nil {
		return nil, fmt.Errorf("bw list items: unexpected output: %w", err)
	}
	return items, nil
}

func (c *CLI) ListItems(ctx context.Context, folderID string) ([]Item, error) {
	if folderID == "" {
		return nil, errors.New("bitwarden: folder id is required")
	}
	return c.listItems(ctx, "--folderid", folderID)
}

func (c *CLI) ListTrash(ctx context.Context, folderID string) ([]Item, error) {
	if folderID == "" {
		return nil, errors.New("bitwarden: folder id is required")
	}
	// bw ORs multiple filters, so filter by folder here rather than passing
	// --folderid alongside --trash.
	items, err := c.listItems(ctx, "--trash")
	if err != nil {
		return nil, err
	}
	out := items[:0]
	for _, it := range items {
		if it.FolderID == folderID {
			out = append(out, it)
		}
	}
	return out, nil
}

func (c *CLI) writeItem(ctx context.Context, item Item, args ...string) (Item, error) {
	if err := CheckNoteSize(item.Name, item.Notes); err != nil {
		return Item{}, err
	}
	payload, err := encodeJSON(item)
	if err != nil {
		return Item{}, err
	}
	out, err := c.run(ctx, payload, nil, args...)
	if err != nil {
		return Item{}, err
	}
	var written Item
	if err := json.Unmarshal(out, &written); err != nil || written.ID == "" {
		return Item{}, fmt.Errorf("bw %s item: unexpected output", args[0])
	}
	return written, nil
}

func (c *CLI) Create(ctx context.Context, item Item) (Item, error) {
	item.ID = ""
	return c.writeItem(ctx, item, "create", "item")
}

func (c *CLI) Edit(ctx context.Context, item Item) (Item, error) {
	if item.ID == "" {
		return Item{}, errors.New("bitwarden: edit requires an item id")
	}
	return c.writeItem(ctx, item, "edit", "item", item.ID)
}

func (c *CLI) Delete(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("bitwarden: delete requires an item id")
	}
	_, err := c.run(ctx, nil, nil, "delete", "item", id)
	return err
}

func (c *CLI) Restore(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("bitwarden: restore requires an item id")
	}
	_, err := c.run(ctx, nil, nil, "restore", "item", id)
	return err
}
