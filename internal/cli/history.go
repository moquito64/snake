package cli

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	snakecrypto "snake/internal/crypto"
	"snake/internal/store"
)

func newHistoryCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var (
		db         string
		showValues bool
	)
	cmd := &cobra.Command{
		Use:   "history <key[@db]>",
		Args:  cobra.ExactArgs(1),
		Short: "Show previous values of a secret (local to this machine)",
		Long: "Show previous values of a secret, newest first. A value is kept whenever it is\n" +
			"overwritten or deleted, by set, delete, sync or restore (the last " + strconv.Itoa(store.HistoryLimit) + " per key).\n" +
			"History stays on this machine; `delete --purge` erases it.\n\n" +
			"  snake get --version 1 <key>    print a previous value\n" +
			"  snake restore <key> [version]  make it current again (syncs as a new change)",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			namespace, key, err := parseKeyArg(args[0], db)
			if err != nil {
				return err
			}
			entries, err := app.store.ListHistory(namespace, key)
			if err != nil {
				return err
			}
			current, err := app.store.GetSecret(namespace, key)
			if err != nil && len(entries) == 0 {
				return err
			}
			var accessKey []byte
			if showValues {
				session, err := app.auth.ResolveSession()
				if err != nil {
					return err
				}
				accessKey = session.AccessKey
			}
			render := func(cipher []byte) string {
				if !showValues {
					return ""
				}
				plain, err := snakecrypto.Decrypt(accessKey, cipher)
				if err != nil {
					return "<can't decrypt>"
				}
				return renderListValue(plain, false)
			}
			fmt.Printf("%-8s %-22s %-8s %8s  %s\n", "VERSION", "WRITTEN", "REPLACED", "SIZE", "")
			if current != nil {
				if current.DeletedAt != nil {
					fmt.Printf("%-8s %-22s %-8s %8s  %s\n", "current", formatLocal(*current.DeletedAt), "", "-", "(deleted)")
				} else {
					fmt.Printf("%-8s %-22s %-8s %8s  %s\n", "current", formatLocal(current.UpdatedAt), "", sizeOf(current.Value), render(current.Value))
				}
			}
			for i, e := range entries {
				fmt.Printf("%-8d %-22s %-8s %8s  %s\n", i+1, formatLocal(e.UpdatedAt), e.Reason, sizeOf(e.Value), render(e.Value))
			}
			if len(entries) == 0 {
				fmt.Fprintln(os.Stderr, "no previous values")
			}
			return nil
		}),
	}
	cmd.Flags().StringVar(&db, "db", "", dbFlagHelp)
	cmd.Flags().BoolVarP(&showValues, "values", "v", false, "show decrypted values")
	return cmd
}

func newRestoreCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var db string
	cmd := &cobra.Command{
		Use:   "restore <key[@db]> [version]",
		Args:  cobra.RangeArgs(1, 2),
		Short: "Make a previous value current again (default: version 1)",
		Long: "Make a previous value from `snake history` current again. This also brings back\n" +
			"deleted secrets. The restore is a new change, so it syncs to other machines, and the\n" +
			"value it replaces goes to history.",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			namespace, key, err := parseKeyArg(args[0], db)
			if err != nil {
				return err
			}
			version := 1
			if len(args) == 2 {
				if version, err = strconv.Atoi(args[1]); err != nil {
					return fmt.Errorf("version must be a number from `snake history`, got %q", args[1])
				}
			}
			if _, err := app.auth.ResolveSession(); err != nil {
				return err
			}
			entry, err := app.store.RestoreSecret(namespace, key, version, time.Now().UTC().UnixMilli())
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "restored %s to version %d (written %s)\n",
				store.FormatKey(namespace, key), version, formatLocal(entry.UpdatedAt))
			return nil
		}),
	}
	cmd.Flags().StringVar(&db, "db", "", dbFlagHelp)
	return cmd
}

func formatLocal(millis int64) string {
	return time.UnixMilli(millis).Local().Format("2006-01-02 15:04:05")
}

// sizeOf reports the plaintext size of an AES-GCM value (nonce + tag removed).
func sizeOf(cipher []byte) string {
	n := len(cipher) - snakecrypto.NonceSize - 16
	if n < 0 {
		n = 0
	}
	return strconv.Itoa(n) + " B"
}
