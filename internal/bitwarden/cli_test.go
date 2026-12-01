package bitwarden

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeBW installs a shell script named bw that records its argv, stdin and
// selected env vars, then prints a canned response for the subcommand. The
// real bw is never on PATH and BW_SESSION is cleared, so these tests cannot
// reach a real vault.
func fakeBW(t *testing.T, responses map[string]string) (bin, logDir string) {
	t.Helper()
	dir := t.TempDir()
	logDir = filepath.Join(dir, "log")
	if err := os.Mkdir(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var cases strings.Builder
	for sub, out := range responses {
		cases.WriteString("  \"" + sub + "\") cat <<'JSON'\n" + out + "\nJSON\n  ;;\n")
	}
	script := `#!/bin/sh
LOG="` + logDir + `"
printf '%s\n' "$@" > "$LOG/argv"
cat > "$LOG/stdin"
printf '%s' "$BW_SESSION" > "$LOG/session"
printf '%s' "$SNAKE_BW_PASSWORD" > "$LOG/password"
printf '%s|%s' "$BW_CLIENTID" "$BW_CLIENTSECRET" > "$LOG/apikey"
shift # --nointeraction
key="$1"
[ "$1" = list ] || [ "$1" = create ] || [ "$1" = edit ] && key="$1 $2"
case "$key" in
` + cases.String() + `  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`
	bin = filepath.Join(dir, "bw")
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+"/usr/bin:/bin")
	t.Setenv("BW_SESSION", "")
	t.Setenv("BW_CLIENTID", "")
	t.Setenv("BW_CLIENTSECRET", "")
	return bin, logDir
}

func readLog(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

const sampleItem = `{"object":"item","id":"i1","folderId":"f1","type":2,"name":"snake/default/k","notes":"v",
"favorite":true,"secureNote":{"type":0},"passwordHistory":[{"password":"x"}],
"fields":[{"name":"snake_key","value":"k","type":1,"linkedId":null}],
"revisionDate":"2026-10-01T10:00:00.000Z","deletedDate":null}`

func TestCreateItemSendsJSONOnStdinNotArgv(t *testing.T) {
	bin, logs := fakeBW(t, map[string]string{"create item": sampleItem})
	c := &CLI{Bin: bin, Session: "sess-123"}
	it := Item{FolderID: "f1", Name: "snake/default/k", Notes: "super-secret-value"}
	it.SetField("snake_key", "k")
	got, err := c.Create(context.Background(), it)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "i1" || got.Field("snake_key") != "k" || got.RevisionDate.IsZero() {
		t.Fatalf("unexpected parsed item: %+v", got)
	}
	argv := readLog(t, logs, "argv")
	if strings.Contains(argv, "super-secret-value") || argv != "--nointeraction\ncreate\nitem\n" {
		t.Fatalf("argv = %q", argv)
	}
	if readLog(t, logs, "session") != "sess-123" {
		t.Fatal("session not passed via env")
	}
	raw, err := base64.StdEncoding.DecodeString(readLog(t, logs, "stdin"))
	if err != nil {
		t.Fatalf("stdin not base64: %v", err)
	}
	var sent map[string]any
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	if sent["notes"] != "super-secret-value" || sent["type"] != float64(TypeSecureNote) || sent["folderId"] != "f1" {
		t.Fatalf("sent = %v", sent)
	}
	if _, hasID := sent["id"]; hasID {
		t.Fatal("create must not send an id")
	}
}

func TestEditPreservesUnknownAttributes(t *testing.T) {
	bin, logs := fakeBW(t, map[string]string{"edit item": sampleItem})
	var it Item
	if err := json.Unmarshal([]byte(sampleItem), &it); err != nil {
		t.Fatal(err)
	}
	it.Notes = "new"
	it.SetField("snake_updated_at", "123")
	c := &CLI{Bin: bin}
	if _, err := c.Edit(context.Background(), it); err != nil {
		t.Fatal(err)
	}
	if argv := readLog(t, logs, "argv"); argv != "--nointeraction\nedit\nitem\ni1\n" {
		t.Fatalf("argv = %q", argv)
	}
	raw, _ := base64.StdEncoding.DecodeString(readLog(t, logs, "stdin"))
	var sent map[string]any
	_ = json.Unmarshal(raw, &sent)
	if sent["notes"] != "new" || sent["favorite"] != true || sent["passwordHistory"] == nil {
		t.Fatalf("edit lost attributes: %v", sent)
	}
	if fields := sent["fields"].([]any); len(fields) != 2 {
		t.Fatalf("fields = %v", fields)
	}
}

func TestListTrashFiltersByFolder(t *testing.T) {
	bin, logs := fakeBW(t, map[string]string{"list items": `[
		{"id":"a","folderId":"f1","type":2,"name":"x","deletedDate":"2026-10-01T00:00:00Z"},
		{"id":"b","folderId":"other","type":2,"name":"y","deletedDate":"2026-10-01T00:00:00Z"}]`})
	c := &CLI{Bin: bin}
	items, err := c.ListTrash(context.Background(), "f1")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].ID != "a" || items[0].DeletedDate == nil {
		t.Fatalf("items = %+v", items)
	}
	if argv := readLog(t, logs, "argv"); argv != "--nointeraction\nlist\nitems\n--trash\n" {
		t.Fatalf("argv = %q", argv)
	}
}

func TestEnsureFolderFindsExactNameOrCreates(t *testing.T) {
	bin, _ := fakeBW(t, map[string]string{
		"list folders":  `[{"id":"f0","name":"snake-old"},{"id":"f1","name":"snake"}]`,
		"create folder": `{"id":"f9","name":"new"}`,
	})
	c := &CLI{Bin: bin}
	if id, err := c.EnsureFolder(context.Background(), "snake", false); err != nil || id != "f1" {
		t.Fatalf("got %q, %v", id, err)
	}
	if id, err := c.EnsureFolder(context.Background(), "new", false); err != nil || id != "" {
		t.Fatalf("dry lookup should not create: %q, %v", id, err)
	}
	if id, err := c.EnsureFolder(context.Background(), "new", true); err != nil || id != "f9" {
		t.Fatalf("got %q, %v", id, err)
	}
}

func TestOpenUnlocksWithPromptedPasswordViaEnv(t *testing.T) {
	// The fake reports "locked" for status and a session for unlock.
	bin, logs := fakeBW(t, map[string]string{
		"status": `{"status":"locked"}`,
		"unlock": "new-session-key",
	})
	var prompts []string
	c, err := Open(context.Background(), bin, func(label string) ([]byte, error) {
		prompts = append(prompts, label)
		return []byte("hunter2"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Session != "new-session-key" {
		t.Fatalf("session = %q", c.Session)
	}
	if len(prompts) != 1 || prompts[0] != "Bitwarden master password" {
		t.Fatalf("prompts = %v", prompts)
	}
	argv := readLog(t, logs, "argv")
	if strings.Contains(argv, "hunter2") || !strings.Contains(argv, "--passwordenv\nSNAKE_BW_PASSWORD") {
		t.Fatalf("argv = %q", argv)
	}
	if readLog(t, logs, "password") != "hunter2" {
		t.Fatal("password not passed via env")
	}
}

func TestOpenLockedWithoutPrompter(t *testing.T) {
	bin, _ := fakeBW(t, map[string]string{"status": `{"status":"locked"}`})
	if _, err := Open(context.Background(), bin, nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v", err)
	}
}

func TestOpenUsesValidEnvSession(t *testing.T) {
	bin, logs := fakeBW(t, map[string]string{"status": `{"status":"unlocked"}`})
	t.Setenv("BW_SESSION", "from-env")
	c, err := Open(context.Background(), bin, func(string) ([]byte, error) {
		t.Fatal("must not prompt when BW_SESSION is valid")
		return nil, nil
	})
	if err != nil || c.Session != "from-env" || readLog(t, logs, "session") != "from-env" {
		t.Fatalf("c=%+v err=%v", c, err)
	}
}

func TestOpenUnauthenticatedLogsInWithAPIKeyFromEnv(t *testing.T) {
	bin, logs := fakeBW(t, map[string]string{
		"status": `{"status":"unauthenticated"}`,
		"login":  "logged in",
		"unlock": "s",
	})
	t.Setenv("BW_CLIENTID", "user.abc")
	t.Setenv("BW_CLIENTSECRET", "shh")
	var sawLogin bool
	_, err := Open(context.Background(), bin, func(label string) ([]byte, error) {
		// By the time we're asked for the password, login has run.
		sawLogin = readLog(t, logs, "apikey") == "user.abc|shh"
		return []byte("pw"), nil
	})
	if err != nil || !sawLogin {
		t.Fatalf("err=%v sawLogin=%v", err, sawLogin)
	}
}

func TestMissingBinary(t *testing.T) {
	c := &CLI{Bin: filepath.Join(t.TempDir(), "no-such-bw")}
	if err := c.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("err = %v", err)
	}
}

func TestNoteSizeLimit(t *testing.T) {
	if EncryptedNoteLen(MaxNoteBytes) > maxEncryptedChars {
		t.Fatalf("MaxNoteBytes too large: %d", EncryptedNoteLen(MaxNoteBytes))
	}
	if EncryptedNoteLen(MaxNoteBytes+1) <= maxEncryptedChars {
		t.Fatal("MaxNoteBytes is not the maximum")
	}
	if err := CheckNoteSize("k", strings.Repeat("a", MaxNoteBytes)); err != nil {
		t.Fatal(err)
	}
	err := CheckNoteSize("big@work", strings.Repeat("a", 9000))
	var tl *TooLargeError
	if !errors.As(err, &tl) || !strings.Contains(err.Error(), "big@work is 8.8 KB") {
		t.Fatalf("err = %v", err)
	}
}
