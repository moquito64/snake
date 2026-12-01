package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"snake/internal/bitwarden"
	"snake/internal/store"
	"snake/internal/syncer"
)

func newSyncCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var (
		dryRun  bool
		force   bool
		verbose bool
	)
	cmd := &cobra.Command{
		Use:   "sync",
		Args:  cobra.NoArgs,
		Short: "Sync secrets with Bitwarden (last write wins)",
		Long: "Sync every record with one Bitwarden secure note per key, in the configured folder.\n\n" +
			"Unlocking: uses BW_SESSION if it is valid; otherwise logs in with the API key\n" +
			"(BW_CLIENTID/BW_CLIENTSECRET, prompted if unset) and prompts for the master\n" +
			"password. The session is kept in memory for this run only.",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			session, err := app.auth.ResolveSession()
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			defer stop()
			vault, err := bitwarden.Open(ctx, "", terminalPrompter())
			if err != nil {
				return err
			}
			if !dryRun {
				release, err := waitForSyncLock(ctx, app.store)
				if err != nil {
					return err
				}
				defer release()
			}
			report, err := syncer.Run(ctx, app.store, vault, session.AccessKey, syncOptions(app.cfg, dryRun, force))
			if report != nil {
				printSyncReport(report, dryRun, verbose, app.cfg.Bitwarden.FolderName())
			}
			if err != nil {
				return err
			}
			if failed := report.Failed(); len(failed) > 0 {
				return fmt.Errorf("%d record(s) could not be synced", len(failed))
			}
			if !dryRun {
				// A clean manual sync clears a stale background-sync failure.
				if st, err := app.store.BackgroundState(); err == nil && st.ErrorKind == store.BgErrorSync {
					_ = app.store.SetMetas(map[string]string{
						store.MetaBgLastError: "", store.MetaBgLastErrorAt: "", store.MetaBgErrorKind: "",
					})
				}
			}
			return nil
		}),
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would change without writing to Bitwarden or the local database")
	cmd.Flags().BoolVar(&force, "force", false, "take Bitwarden's copy for every key present on both sides")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "also list records that are already in sync")
	cmd.AddCommand(newSyncStatusCmd(withApp), newSyncUnlockCmd(),
		newSyncStartCmd(withApp), newSyncStopCmd(withApp), newSyncDaemonCmd(withApp))
	return cmd
}

// waitForSyncLock takes the sync lock, waiting up to a minute for a
// background sync that is already running.
func waitForSyncLock(ctx context.Context, st *store.Store) (func(), error) {
	deadline := time.Now().Add(time.Minute)
	announced := false
	for {
		release, err := st.AcquireSyncLock(syncLockLease)
		if !errors.Is(err, store.ErrSyncLocked) {
			return release, err
		}
		if time.Now().After(deadline) {
			return nil, errors.New("another snake sync is still running; try again shortly")
		}
		if !announced {
			fmt.Fprintln(os.Stderr, "waiting for another sync to finish...")
			announced = true
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func printSyncReport(r *syncer.Report, dryRun, verbose bool, folder string) {
	for _, w := range r.Warnings {
		fmt.Fprintln(os.Stderr, "warning: "+w)
	}
	if r.FolderMissing {
		fmt.Printf("Bitwarden folder %q does not exist yet; it would be created\n", folder)
	}
	var shown []syncer.Action
	for _, a := range r.Actions {
		if (a.Kind != syncer.Noop && a.Kind != syncer.Refresh) || verbose {
			shown = append(shown, a)
		}
	}
	if len(shown) > 0 {
		fmt.Printf("%-17s %-36s %s\n", "ACTION", "KEY", "REASON")
		for _, a := range shown {
			reason := a.Reason
			if a.Err != nil {
				reason = "FAILED: " + a.Err.Error()
			}
			fmt.Printf("%-17s %-36s %s\n", a.Kind, store.FormatKey(a.Namespace, a.Key), reason)
		}
	}
	prefix := ""
	if dryRun {
		prefix = "dry run: would have "
	}
	fmt.Printf("%spulled %d, pushed %d, deleted %d, linked %d, unchanged %d, errors %d\n",
		prefix,
		r.Count(syncer.PullCreate, syncer.PullUpdate),
		r.Count(syncer.PushCreate, syncer.PushUpdate, syncer.PushDelete),
		r.Count(syncer.PullDelete, syncer.DeleteDuplicate),
		r.Count(syncer.Link),
		r.Count(syncer.Noop, syncer.Refresh),
		len(r.Failed()))
}

func newSyncStatusCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Args:  cobra.NoArgs,
		Short: "Show local sync state (offline; does not contact Bitwarden)",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			last, err := app.store.LastSyncAt()
			if err != nil {
				return err
			}
			records, err := app.store.ListSyncRecords()
			if err != nil {
				return err
			}
			synced := 0
			var pending []string
			for _, rec := range records {
				if rec.Namespace == "clip" && !app.cfg.Bitwarden.SyncClip {
					continue
				}
				if rec.BWItemID != "" {
					synced++
				}
				if rec.Pending() {
					state := "changed"
					switch {
					case rec.BWItemID == "":
						state = "new"
					case rec.DeletedAt != nil:
						state = "deleted"
					}
					pending = append(pending, fmt.Sprintf("  %-8s %s", state, store.FormatKey(rec.Namespace, rec.Key)))
				}
			}
			fmt.Printf("folder:       %s\n", app.cfg.Bitwarden.FolderName())
			fmt.Printf("clip synced:  %v\n", app.cfg.Bitwarden.SyncClip)
			fmt.Printf("last sync:    %s\n", formatMillis(last))
			fmt.Printf("linked items: %d\n", synced)
			fmt.Printf("pending:      %d\n", len(pending))
			for _, line := range pending {
				fmt.Println(line)
			}
			bg, err := app.store.BackgroundState()
			if err != nil {
				return err
			}
			now := time.Now()
			switch {
			case !bg.Enabled:
				fmt.Println("background:   off (snake sync start)")
			case backgroundLive(bg, now) && processAlive(bg.PID):
				fmt.Printf("background:   running (pid %d, every %s, last run %s)\n", bg.PID, bg.Interval, ago(now, bg.HeartbeatAt))
			default:
				fmt.Println("background:   stopped")
			}
			if bg.Enabled && bg.LastOKAt > 0 {
				fmt.Printf("bg last ok:   %s\n", ago(now, bg.LastOKAt))
			}
			for _, w := range backgroundWarnings(bg, now, processAlive) {
				fmt.Println("problem:      " + w)
			}
			return nil
		}),
	}
}

func newSyncUnlockCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "unlock",
		Args:  cobra.NoArgs,
		Short: "Unlock Bitwarden and print an export line for BW_SESSION",
		Long: "Unlock Bitwarden once and reuse the session for later runs:\n\n" +
			"  eval \"$(snake sync unlock)\"\n\n" +
			"The session key is only printed when stdout is not a terminal.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if isTerminal(os.Stdout) {
				return errors.New(`refusing to print the session key to a terminal; run: eval "$(snake sync unlock)"`)
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			defer stop()
			vault, err := bitwarden.Open(ctx, "", terminalPrompter())
			if err != nil {
				return err
			}
			fmt.Printf("export BW_SESSION=%s\n", shellQuote(vault.Session))
			return nil
		},
	}
}

// terminalPrompter reads hidden input from the terminal, or returns nil when
// stdin is not a terminal.
func terminalPrompter() bitwarden.Prompter {
	if !isTerminal(os.Stdin) {
		return nil
	}
	return func(label string) ([]byte, error) {
		fmt.Fprintf(os.Stderr, "%s (input hidden): ", label)
		value, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return value, err
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
