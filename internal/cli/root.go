package cli

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"snake/internal/apiserver"
	"snake/internal/auth"
	"snake/internal/clipboard"
	"snake/internal/config"
	snakecrypto "snake/internal/crypto"
	"snake/internal/store"
	snakeui "snake/internal/ui"
)

const (
	defaultIdentityPath = "~/.ssh/id_snake"
	timeFormat          = "2006-01-02T15:04:05.000Z07:00"
)

// Version is stamped at build time via
// -ldflags "-X snake/internal/cli.Version=v1.2.3".
var Version = "dev"

type app struct {
	store *store.Store
	auth  *auth.Service
	cfg   config.Config
}

func NewRootCmd() *cobra.Command {
	var identityOverride string

	root := &cobra.Command{
		Use:     "snake",
		Short:   "Snake local-first secret manager",
		Version: Version,
		// Errors are about input or state, not syntax; don't dump usage.
		// main prints the error once.
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVar(&identityOverride, "identity", "", "path to the snake identity key")

	withApp := func(fn func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error {
		return func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load()
			if err != nil {
				return err
			}
			if strings.TrimSpace(cfg.Identity) == "" {
				cfg.Identity = defaultIdentityPath
			}
			if value := strings.TrimSpace(os.Getenv("SNAKE_IDENTITY")); value != "" {
				cfg.Identity = value
			}
			if value := strings.TrimSpace(identityOverride); value != "" {
				cfg.Identity = value
			}
			st, err := store.OpenDefault()
			if err != nil {
				return err
			}
			defer st.Close()
			// Opportunistic GC: tombstones only exist so deletions propagate
			// via sync; drop old ones (once sync is in use, only pushed ones).
			cutoff := time.Now().Add(-store.TombstoneRetention).UTC().UnixMilli()
			if _, err := st.PurgeExpiredTombstones(cutoff); err != nil {
				fmt.Fprintf(os.Stderr, "warning: tombstone cleanup failed: %v\n", err)
			}
			switch cmd.CommandPath() {
			case "snake sync daemon", "snake sync start", "snake sync stop", "snake sync status", "snake doctor":
				// These manage or report background sync themselves.
			default:
				warnBackgroundSync(st)
			}
			return fn(cmd, args, &app{
				store: st,
				auth:  auth.NewService(st, cfg.Identity),
				cfg:   cfg,
			})
		}
	}

	root.AddCommand(
		newSetCmd(withApp),
		newGetCmd(withApp),
		newListCmd(withApp),
		newListDBsCmd(withApp),
		newFindCmd(withApp),
		newDeleteCmd(withApp),
		newSyncCmd(withApp),
		newBackupCmd(withApp),
		newRunCmd(withApp),
		newDoctorCmd(withApp),
		newHistoryCmd(withApp),
		newRestoreCmd(withApp),
		newTokensCmd(withApp),
		newConfigCmd(),
		&cobra.Command{
			Use:   "version",
			Args:  cobra.NoArgs,
			Short: "Print the snake version",
			Run: func(cmd *cobra.Command, args []string) {
				fmt.Println("snake " + Version)
			},
		},
		newClipCmd(withApp),
		newUICmd(withApp),
	)
	addUsageHints(root)
	addCompletions(root)
	return root
}

// addUsageHints appends the command's usage line to argument and flag
// errors, since usage is no longer dumped on every error.
func addUsageHints(cmd *cobra.Command) {
	hint := func(c *cobra.Command, err error) error {
		return fmt.Errorf("%w\nusage: %s", err, c.UseLine())
	}
	if validate := cmd.Args; validate != nil {
		cmd.Args = func(c *cobra.Command, args []string) error {
			if err := validate(c, args); err != nil {
				return hint(c, err)
			}
			return nil
		}
	}
	cmd.SetFlagErrorFunc(hint)
	for _, sub := range cmd.Commands() {
		addUsageHints(sub)
	}
}

func newSetCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var filePath, db string
	cmd := &cobra.Command{
		Use:   "set <key[@db]> [value]",
		Args:  cobra.RangeArgs(1, 2),
		Short: "Store a value in the default db or in key@db form",
		Long: "Store a value in the default db or in key@db form.\n\n" +
			"Omit the value to be prompted with hidden input (or pipe it via stdin).\n" +
			"Note: a value passed as an argument is visible in shell history and\n" +
			"process listings; prefer the prompt, stdin, or --file for sensitive data.\n\n" +
			keySpecHelp,
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			namespace, key, err := parseKeyArg(args[0], db)
			if err != nil {
				return err
			}
			if err := warnNewDBFromAt(app, args[0], db, namespace, key); err != nil {
				return err
			}
			var value []byte
			var contentType string
			if filePath != "" {
				value, err = os.ReadFile(filePath)
				if err != nil {
					return err
				}
				contentType = store.DetectContentType(value, filepath.Base(filePath))
			} else {
				value, err = commandValue(args, store.FormatKey(namespace, key))
				if err != nil {
					return err
				}
				contentType = "text/plain"
			}
			session, err := app.auth.ResolveSession()
			if err != nil {
				return err
			}
			ciphertext, err := snakecrypto.Encrypt(session.AccessKey, value)
			if err != nil {
				return err
			}
			if err := app.store.UpsertSecret(namespace, key, ciphertext, time.Now().UTC().UnixMilli(), contentType); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "stored %s (%d bytes, %s)\n", store.FormatKey(namespace, key), len(value), contentType)
			return nil
		}),
	}
	cmd.Flags().StringVar(&filePath, "file", "", "read value from file (auto-detects content type)")
	cmd.Flags().StringVar(&db, "db", "", dbFlagHelp)
	return cmd
}

func newGetCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var (
		outPath, db string
		version     int
	)
	cmd := &cobra.Command{
		Use:   "get <key[@db]>",
		Args:  cobra.ExactArgs(1),
		Short: "Decrypt and print a secret",
		Long:  "Decrypt and print a secret.\n\n" + keySpecHelp,
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			namespace, key, err := parseKeyArg(args[0], db)
			if err != nil {
				return err
			}
			session, err := app.auth.ResolveSession()
			if err != nil {
				return err
			}
			var rec *store.SecretRecord
			if version > 0 {
				entry, herr := app.store.HistoryVersion(namespace, key, version)
				if herr != nil {
					return herr
				}
				rec = &store.SecretRecord{Value: entry.Value, ContentType: entry.ContentType}
			} else {
				rec, err = app.store.GetActiveSecret(namespace, key)
				if errors.Is(err, store.ErrSecretNotFound) {
					if ns, k, ok := literalKeyFallback(args[0], db); ok {
						rec, err = app.store.GetActiveSecret(ns, k)
					}
				}
				if err != nil {
					return err
				}
			}
			plaintext, err := snakecrypto.Decrypt(session.AccessKey, rec.Value)
			if err != nil {
				return err
			}
			if outPath != "" {
				return os.WriteFile(outPath, plaintext, 0o600)
			}
			// Warn if binary data is about to be written to a terminal.
			if !strings.HasPrefix(rec.ContentType, "text/") && isTerminal(os.Stdout) {
				fmt.Fprintf(os.Stderr, "warning: writing binary content (%s) to terminal\n", rec.ContentType)
			}
			_, err = os.Stdout.Write(plaintext)
			return err
		}),
	}
	cmd.Flags().StringVar(&outPath, "out", "", "write decrypted value to file instead of stdout")
	cmd.Flags().StringVar(&db, "db", "", dbFlagHelp)
	cmd.Flags().IntVar(&version, "version", 0, "print previous value N from `snake history` (1 = most recent)")
	return cmd
}

func newListCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var (
		keysOnly   bool
		valuesOnly bool
		reverse    bool
		delimiter  string
		binaryVals bool
	)
	cmd := &cobra.Command{
		Use:   "list [@db|db]",
		Args:  cobra.RangeArgs(0, 1),
		Short: "List keys and values in a skate-like format",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			namespace := ""
			var err error
			if len(args) == 1 {
				namespace, err = store.ParseNamespaceSpec(args[0])
				if err != nil {
					return err
				}
			}
			session, err := app.auth.ResolveSession()
			if err != nil {
				return err
			}
			writer := bufio.NewWriter(os.Stdout)
			defer writer.Flush()
			if keysOnly {
				// Keys are stored in plaintext; no need to fetch or decrypt values.
				records, err := app.store.ListSecrets(namespace)
				if err != nil {
					return err
				}
				if reverse {
					reverseSlice(records)
				}
				for _, rec := range records {
					fmt.Fprintln(writer, store.FormatKey(rec.Namespace, rec.Key))
				}
				return nil
			}
			records, err := app.store.ListSecretsFull(namespace)
			if err != nil {
				return err
			}
			if reverse {
				reverseSlice(records)
			}
			for _, rec := range records {
				value, err := snakecrypto.Decrypt(session.AccessKey, rec.Value)
				if err != nil {
					return err
				}
				rendered := renderListValue(value, binaryVals)
				if valuesOnly {
					fmt.Fprintln(writer, rendered)
					continue
				}
				fmt.Fprintf(writer, "%s%s%s\n", store.FormatKey(rec.Namespace, rec.Key), delimiter, rendered)
			}
			return nil
		}),
	}
	cmd.Flags().BoolVarP(&keysOnly, "keys", "k", false, "list keys only")
	cmd.Flags().BoolVarP(&valuesOnly, "values", "v", false, "list values only")
	cmd.Flags().BoolVarP(&reverse, "reverse", "r", false, "reverse lexicographic order")
	cmd.Flags().StringVarP(&delimiter, "delimiter", "d", "\t", "field delimiter")
	cmd.Flags().BoolVarP(&binaryVals, "binary", "b", false, "show binary values as base64")
	return cmd
}

func newListDBsCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	return &cobra.Command{
		Use:   "list-dbs",
		Args:  cobra.NoArgs,
		Short: "List databases",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			if _, err := app.auth.ResolveSession(); err != nil {
				return err
			}
			namespaces, err := app.store.ListNamespaces()
			if err != nil {
				return err
			}
			for _, namespace := range namespaces {
				fmt.Println(namespace)
			}
			return nil
		}),
	}
}

func newFindCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	return &cobra.Command{
		Use:   "find <query>",
		Args:  cobra.ExactArgs(1),
		Short: "Search secrets by key or database",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			if _, err := app.auth.ResolveSession(); err != nil {
				return err
			}
			records, err := app.store.FindSecrets(args[0])
			if err != nil {
				return err
			}
			// Score once per record, not once per comparison.
			scores := make([]int, len(records))
			for i, rec := range records {
				scores[i] = fuzzyScore(args[0], rec)
			}
			order := make([]int, len(records))
			for i := range order {
				order[i] = i
			}
			sort.SliceStable(order, func(i, j int) bool {
				return scores[order[i]] < scores[order[j]]
			})
			sorted := make([]store.SecretMeta, len(records))
			for i, idx := range order {
				sorted[i] = records[idx]
			}
			records = sorted
			fmt.Printf("%-30s %-28s\n", "KEY", "UPDATED AT")
			for _, rec := range records {
				fmt.Printf("%-30s %-28s\n", store.FormatKey(rec.Namespace, rec.Key), formatMillis(rec.UpdatedAt))
			}
			return nil
		}),
	}
}

func newDeleteCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var (
		purge bool
		db    string
	)
	cmd := &cobra.Command{
		Use:   "delete <key[@db]>",
		Args:  cobra.ExactArgs(1),
		Short: "Soft delete a secret or hard delete with --purge",
		Long:  "Soft delete a secret (a tombstone that sync propagates) or hard delete it with --purge.\n\n" + keySpecHelp,
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			namespace, key, err := parseKeyArg(args[0], db)
			if err != nil {
				return err
			}
			if _, err := app.auth.ResolveSession(); err != nil {
				return err
			}
			if _, err := app.store.GetActiveSecret(namespace, key); errors.Is(err, store.ErrSecretNotFound) {
				if ns, k, ok := literalKeyFallback(args[0], db); ok {
					if _, err := app.store.GetActiveSecret(ns, k); err == nil {
						namespace, key = ns, k
					}
				}
			}
			if purge {
				synced, err := app.store.IsSynced(namespace, key)
				if err != nil {
					return err
				}
				if err := app.store.PurgeSecret(namespace, key); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "purged %s\n", store.FormatKey(namespace, key))
				if synced {
					fmt.Fprintf(os.Stderr, "warning: %s is synced to Bitwarden and will come back on the next sync; "+
						"use `snake delete` (without --purge) to delete it everywhere\n", store.FormatKey(namespace, key))
				}
				return nil
			}
			if err := app.store.SoftDeleteSecret(namespace, key, time.Now().UTC().UnixMilli()); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "deleted %s\n", store.FormatKey(namespace, key))
			return nil
		}),
	}
	cmd.Flags().BoolVar(&purge, "purge", false, "hard delete the secret instead of creating a tombstone")
	cmd.Flags().StringVar(&db, "db", "", dbFlagHelp)
	return cmd
}

const (
	dbFlagHelp  = "database to use; the key argument is then taken literally (no @db parsing)"
	keySpecHelp = "Keys: \"key\" is in the default db, \"key@db\" in db. The last @ separates the db,\n" +
		"so for a key containing @ (e.g. an email) escape it, \"me\\@example.com\", or pass\n" +
		"--db default and the key as-is."
)

// parseKeyArg resolves a key argument. With --db the argument is the literal
// key; otherwise it is parsed as key[@db].
func parseKeyArg(arg, db string) (string, string, error) {
	if db = strings.TrimSpace(db); db != "" {
		key := strings.TrimSpace(arg)
		if key == "" {
			return "", "", errors.New("key is required")
		}
		return db, key, nil
	}
	return store.ParseKeySpec(arg)
}

// literalKeyFallback returns the whole argument as a key in the default db,
// for when "me@example.com" was meant literally rather than as key@db.
func literalKeyFallback(arg, db string) (string, string, bool) {
	if strings.TrimSpace(db) != "" || !store.KeySpecNamesDB(arg) {
		return "", "", false
	}
	return store.DefaultNamespace, strings.TrimSpace(arg), true
}

// warnNewDBFromAt warns when "x@y" is about to create database y, which is
// usually a key with an @ in it (an email address) rather than a new db.
func warnNewDBFromAt(app *app, arg, db, namespace, key string) error {
	if strings.TrimSpace(db) != "" || !store.KeySpecNamesDB(arg) {
		return nil
	}
	namespaces, err := app.store.ListNamespaces()
	if err != nil {
		return err
	}
	for _, ns := range namespaces {
		if ns == namespace {
			return nil
		}
	}
	literal := store.FormatKey(store.DefaultNamespace, strings.TrimSpace(arg))
	fmt.Fprintf(os.Stderr, "note: creating new database %q for key %q; if %s is one key, use '%s' or --db default\n",
		namespace, key, strings.TrimSpace(arg), literal)
	return nil
}

func newTokensCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tokens",
		Short: "Manage snake tokens",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Args:  cobra.NoArgs,
		Short: "List active tokens",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			if _, err := app.auth.RequireIdentitySession(); err != nil {
				return err
			}
			tokens, err := app.auth.ListTokens()
			if err != nil {
				return err
			}
			now := time.Now()
			fmt.Printf("%-18s %-28s %-28s %-8s\n", "TOKEN ID", "CREATED AT", "EXPIRES AT", "STATUS")
			for _, token := range tokens {
				status := "active"
				if now.After(token.ExpiresAt) {
					status = "expired"
				}
				fmt.Printf("%-18s %-28s %-28s %-8s\n", token.ID, token.CreatedAt.UTC().Format(timeFormat), token.ExpiresAt.UTC().Format(timeFormat), status)
			}
			return nil
		}),
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "rotate <token-id>",
		Args:  cobra.ExactArgs(1),
		Short: "Rotate a token and print the new value",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			tokenValue, rec, err := app.auth.RotateToken(args[0])
			if err != nil {
				return err
			}
			fmt.Printf("token_id=%s expires_at=%s\n", rec.ID, rec.ExpiresAt.UTC().Format(timeFormat))
			fmt.Println(tokenValue)
			return nil
		}),
	})
	var ttl time.Duration
	createCmd := &cobra.Command{
		Use:   "create",
		Args:  cobra.NoArgs,
		Short: "Create a new token",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			tokenValue, rec, err := app.auth.CreateToken(ttl)
			if err != nil {
				return err
			}
			fmt.Printf("token_id=%s expires_at=%s\n", rec.ID, rec.ExpiresAt.UTC().Format(timeFormat))
			fmt.Println(tokenValue)
			return nil
		}),
	}
	createCmd.Flags().DurationVar(&ttl, "ttl", auth.TokenTTL, "token lifetime (e.g. 720h)")
	cmd.AddCommand(createCmd)
	cmd.AddCommand(&cobra.Command{
		Use:   "delete <token-id>",
		Args:  cobra.ExactArgs(1),
		Short: "Revoke a token",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			if err := app.auth.DeleteToken(args[0]); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "deleted token %s\n", args[0])
			return nil
		}),
	})
	return cmd
}

func newConfigCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Manage Snake configuration",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "set-identity <path>",
		Args:  cobra.ExactArgs(1),
		Short: "Persist the identity path to config",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load()
			if err != nil {
				return err
			}
			cfg.Identity = strings.TrimSpace(args[0])
			if err := config.Save(cfg); err != nil {
				return err
			}
			fmt.Printf("identity path set to %s\n", cfg.Identity)
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "set-bw-folder <name>",
		Args:  cobra.ExactArgs(1),
		Short: "Set the Bitwarden folder snake syncs into (default \"snake\")",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load()
			if err != nil {
				return err
			}
			cfg.Bitwarden.Folder = strings.TrimSpace(args[0])
			if err := config.Save(cfg); err != nil {
				return err
			}
			fmt.Printf("Bitwarden folder set to %s\n", cfg.Bitwarden.FolderName())
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:       "set-sync-clip <true|false>",
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{"true", "false"},
		Short:     "Include the clip database in Bitwarden sync (default false)",
		RunE: func(cmd *cobra.Command, args []string) error {
			value, err := strconv.ParseBool(args[0])
			if err != nil {
				return fmt.Errorf("expected true or false, got %q", args[0])
			}
			cfg, err := config.Load()
			if err != nil {
				return err
			}
			cfg.Bitwarden.SyncClip = value
			if err := config.Save(cfg); err != nil {
				return err
			}
			fmt.Printf("clip sync %s\n", map[bool]string{true: "enabled", false: "disabled"}[value])
			return nil
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Args:  cobra.NoArgs,
		Short: "Print the current config",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load()
			if err != nil {
				return err
			}
			if strings.TrimSpace(cfg.Identity) == "" {
				cfg.Identity = defaultIdentityPath
			}
			cfg.Bitwarden.Folder = cfg.Bitwarden.FolderName()
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(cfg)
		},
	})
	return cmd
}

func commandValue(args []string, keyName string) ([]byte, error) {
	if len(args) >= 2 {
		return []byte(args[1]), nil
	}
	// Interactive terminal: prompt with hidden input instead of silently
	// blocking on a stdin read. Piped/redirected stdin behaves as before.
	if isTerminal(os.Stdin) {
		fmt.Fprintf(os.Stderr, "Enter value for %s (input hidden): ", keyName)
		value, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, err
		}
		if len(value) == 0 {
			return nil, errors.New("empty value; aborted")
		}
		return value, nil
	}
	return io.ReadAll(os.Stdin)
}

func reverseSlice[T any](s []T) {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
}

// isTerminal reports whether f is a terminal. A character-device check is not
// enough: /dev/null is a character device too.
func isTerminal(f *os.File) bool {
	return term.IsTerminal(int(f.Fd()))
}

func renderListValue(value []byte, showBinary bool) string {
	if showBinary {
		return base64.StdEncoding.EncodeToString(value)
	}
	if store.IsPrintableText(value) {
		return string(value)
	}
	return "<binary>"
}

func formatMillis(value int64) string {
	if value == 0 {
		return "-"
	}
	return time.UnixMilli(value).UTC().Format(timeFormat)
}

func fuzzyScore(query string, record store.SecretMeta) int {
	target := strings.ToLower(record.Namespace + "/" + record.Key)
	query = strings.ToLower(strings.TrimSpace(query))
	if strings.Contains(target, query) {
		return 0
	}
	return levenshtein(query, target)
}

func levenshtein(a, b string) int {
	if a == b {
		return 0
	}
	if len(a) == 0 {
		return len(b)
	}
	if len(b) == 0 {
		return len(a)
	}
	prev := make([]int, len(b)+1)
	curr := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		curr[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 0
			if a[i-1] != b[j-1] {
				cost = 1
			}
			curr[j] = min3(curr[j-1]+1, prev[j]+1, prev[j-1]+cost)
		}
		prev, curr = curr, prev
	}
	return prev[len(b)]
}

func min3(a, b, c int) int {
	if a < b && a < c {
		return a
	}
	if b < c {
		return b
	}
	return c
}

// newClipCmd returns the parent `clip` command with push/pull subcommands.
func newClipCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "clip",
		Short: "Copy and paste via the OS clipboard",
	}
	cmd.AddCommand(newClipPushCmd(withApp))
	cmd.AddCommand(newClipPullCmd(withApp))
	return cmd
}

// newClipPushCmd stores clipboard or file contents as clip/latest.
func newClipPushCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	return &cobra.Command{
		Use:   "push [file]",
		Args:  cobra.MaximumNArgs(1),
		Short: "Push clipboard (or a file) into snake as clip/latest",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			var data []byte
			var contentType string
			var err error

			if len(args) == 1 {
				data, err = os.ReadFile(args[0])
				if err != nil {
					return err
				}
				contentType = store.DetectContentType(data, filepath.Base(args[0]))
			} else {
				// Try image first, fall back to text.
				data, err = clipboard.ReadImage()
				if err == nil {
					contentType = "image/png"
				} else {
					data, err = clipboard.ReadText()
					if err != nil {
						return fmt.Errorf("reading clipboard: %w", err)
					}
					contentType = "text/plain"
				}
			}

			if len(data) == 0 {
				return errors.New("clipboard is empty")
			}

			session, err := app.auth.ResolveSession()
			if err != nil {
				return err
			}
			ciphertext, err := snakecrypto.Encrypt(session.AccessKey, data)
			if err != nil {
				return err
			}
			if err := app.store.UpsertSecret("clip", "latest", ciphertext, time.Now().UTC().UnixMilli(), contentType); err != nil {
				return err
			}
			fmt.Printf("pushed %d bytes [%s] → clip/latest\n", len(data), contentType)
			return nil
		}),
	}
}

// newClipPullCmd retrieves clip/latest and writes it to the OS clipboard (text)
// or to a local file (binary/image).
func newClipPullCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var outPath string
	cmd := &cobra.Command{
		Use:   "pull",
		Args:  cobra.NoArgs,
		Short: "Pull clip/latest from snake to the clipboard (or a file for binary)",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			session, err := app.auth.ResolveSession()
			if err != nil {
				return err
			}
			rec, err := app.store.GetActiveSecret("clip", "latest")
			if err != nil {
				return err
			}
			plaintext, err := snakecrypto.Decrypt(session.AccessKey, rec.Value)
			if err != nil {
				return err
			}

			// If --out was given, always write to file.
			if outPath != "" {
				if err := os.WriteFile(outPath, plaintext, 0o600); err != nil {
					return err
				}
				fmt.Printf("wrote %d bytes [%s] → %s\n", len(plaintext), rec.ContentType, outPath)
				return nil
			}

			isImage := strings.HasPrefix(rec.ContentType, "image/")

			if isImage {
				// Try to write image to clipboard; fall back to saving a file.
				if err := clipboard.WriteImage(plaintext); err == nil {
					fmt.Printf("pulled %d bytes [%s] → clipboard\n", len(plaintext), rec.ContentType)
					return nil
				}
				// Save alongside cwd as clip.png / clip.jpg etc.
				ext := ".png"
				if strings.Contains(rec.ContentType, "jpeg") {
					ext = ".jpg"
				}
				dest := "clip" + ext
				if err := os.WriteFile(dest, plaintext, 0o600); err != nil {
					return err
				}
				fmt.Printf("pulled %d bytes [%s] → %s  (use --out to specify path)\n", len(plaintext), rec.ContentType, dest)
				return nil
			}

			if err := clipboard.WriteText(plaintext); err != nil {
				return fmt.Errorf("writing to clipboard: %w", err)
			}
			fmt.Printf("pulled %d bytes [%s] → clipboard\n", len(plaintext), rec.ContentType)
			return nil
		}),
	}
	cmd.Flags().StringVar(&outPath, "out", "", "write to file instead of clipboard")
	return cmd
}

func newUICmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var (
		addr          string
		noOpen        bool
		allowExternal bool
	)
	cmd := &cobra.Command{
		Use:   "ui",
		Short: "Open the web UI in your browser (localhost only)",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			// Safety: refuse non-loopback unless explicitly opted in.
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
			}
			if !allowExternal && host != "127.0.0.1" && host != "localhost" && host != "::1" {
				return fmt.Errorf("%q is not a loopback address; pass --allow-external to override", host)
			}

			session, err := app.auth.ResolveSession()
			if err != nil {
				return err
			}

			// Listen before opening the browser so a busy port fails fast.
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				return err
			}
			defer ln.Close()
			_, port, _ := net.SplitHostPort(ln.Addr().String())

			// Any local process or web page can reach a loopback port, so the
			// API needs a secret: a random token per launch, handed to the
			// browser in the URL fragment (never sent to the server or logged).
			rawToken, err := snakecrypto.RandomKey()
			if err != nil {
				return err
			}
			token := base64.RawURLEncoding.EncodeToString(rawToken)
			api := apiserver.New(app.store, session.AccessKey, token)
			if !allowExternal {
				api.WithAllowedHosts("127.0.0.1:"+port, "localhost:"+port, "[::1]:"+port)
			}

			// Combined mux: token-protected API routes + static UI.
			mux := http.NewServeMux()
			mux.Handle("/api/", api.Handler())
			// Serve the embedded SPA for everything else.
			// Strip the "static/" prefix so index.html is served at "/".
			subFS, err := fs.Sub(snakeui.Static, "static")
			if err != nil {
				return err
			}
			mux.Handle("/", http.FileServer(http.FS(subFS)))

			uiHost := host
			if uiHost == "" || uiHost == "0.0.0.0" || uiHost == "::" {
				uiHost = "127.0.0.1"
			}
			url := "http://" + net.JoinHostPort(uiHost, port) + "/#token=" + token
			srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}

			stop := make(chan os.Signal, 1)
			signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

			errCh := make(chan error, 1)
			go func() {
				if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
					errCh <- err
				}
			}()
			fmt.Fprintf(os.Stderr, "snake ui listening on %s (Ctrl-C to stop)\n", ln.Addr())
			if noOpen {
				fmt.Fprintf(os.Stderr, "open: %s\n", url)
			} else {
				openBrowser(url)
			}

			select {
			case err := <-errCh:
				return err
			case <-stop:
			}
			fmt.Fprintln(os.Stderr, "snake ui shutting down...")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return srv.Shutdown(ctx)
		}),
	}
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:6060", "address to listen on")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "do not auto-open browser")
	cmd.Flags().BoolVar(&allowExternal, "allow-external", false, "allow binding to non-loopback addresses")
	return cmd
}

func openBrowser(url string) {
	var args []string
	switch runtime.GOOS {
	case "windows":
		args = []string{"cmd", "/c", "start", url}
	case "darwin":
		args = []string{"open", url}
	default:
		args = []string{"xdg-open", url}
	}
	// Ignore errors — failing to open a browser is not fatal.
	if len(args) > 0 {
		go exec.Command(args[0], args[1:]...).Start() //nolint:errcheck
	}
}
