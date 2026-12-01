package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"snake/internal/bitwarden"
	"snake/internal/config"
	"snake/internal/store"
	"snake/internal/syncer"
)

const (
	defaultSyncInterval = 5 * time.Minute
	syncLockLease       = 10 * time.Minute
	maxSyncLogBytes     = 1 << 20
)

// statusVault is a vault that can report its lock status (bw status).
type statusVault interface {
	bitwarden.Vault
	Status(ctx context.Context) (string, error)
}

var errSessionGone = errors.New("Bitwarden vault is locked or logged out")

func newSyncStartCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var interval time.Duration
	cmd := &cobra.Command{
		Use:   "start",
		Args:  cobra.NoArgs,
		Short: "Unlock Bitwarden once and sync in the background (default every 5m)",
		Long: "Unlock Bitwarden (prompting if needed) and start a background process that syncs\n" +
			"now and then every --interval. The Bitwarden session lives only in that\n" +
			"process's memory, so it stops on reboot/logout or if the vault gets locked.\n" +
			"Any snake command warns when background sync has stopped or is failing.",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			if interval < time.Minute {
				return errors.New("--interval must be at least 1m")
			}
			if _, err := app.auth.ResolveSession(); err != nil {
				return err
			}
			if err := stopBackground(app.store, false); err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			defer stop()
			vault, err := bitwarden.Open(ctx, "", terminalPrompter())
			if err != nil {
				return err
			}
			logPath, logFile, err := openSyncLog()
			if err != nil {
				return err
			}
			defer logFile.Close()
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			child := exec.Command(exe, "--identity", app.cfg.Identity, "sync", "daemon", "--interval", interval.String())
			child.Env = append(envWithout("BW_SESSION"), "BW_SESSION="+vault.Session)
			child.Stdout, child.Stderr = logFile, logFile
			child.SysProcAttr = detachedProcAttr()

			startedAt := time.Now().UnixMilli()
			if err := app.store.SetMetas(map[string]string{
				store.MetaBgEnabled:     "1",
				store.MetaBgIntervalMs:  strconv.FormatInt(interval.Milliseconds(), 10),
				store.MetaBgPID:         "",
				store.MetaBgHeartbeatAt: "",
				store.MetaBgLastError:   "",
				store.MetaBgLastErrorAt: "",
				store.MetaBgErrorKind:   "",
			}); err != nil {
				return err
			}
			if err := child.Start(); err != nil {
				return err
			}
			pid := child.Process.Pid
			_ = child.Process.Release()

			// Wait for the first run so problems show up now, not later.
			deadline := time.Now().Add(2 * time.Minute)
			for time.Now().Before(deadline) {
				st, err := app.store.BackgroundState()
				if err != nil {
					return err
				}
				if st.LastErrorAt >= startedAt && st.LastError != "" {
					return fmt.Errorf("background sync failed: %s (log: %s)", st.LastError, logPath)
				}
				if st.LastOKAt >= startedAt {
					fmt.Printf("background sync running (pid %d, every %s); log: %s\n", pid, interval, logPath)
					return nil
				}
				if !processAlive(pid) {
					return fmt.Errorf("background sync exited; see %s", logPath)
				}
				time.Sleep(250 * time.Millisecond)
			}
			fmt.Printf("background sync started (pid %d, every %s) but the first run is still going; log: %s\n", pid, interval, logPath)
			return nil
		}),
	}
	cmd.Flags().DurationVar(&interval, "interval", defaultSyncInterval, "time between syncs (minimum 1m)")
	return cmd
}

func newSyncStopCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	return &cobra.Command{
		Use:   "stop",
		Args:  cobra.NoArgs,
		Short: "Stop background sync",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			return stopBackground(app.store, true)
		}),
	}
}

// stopBackground terminates a running background syncer and marks
// background sync disabled.
func stopBackground(st *store.Store, verbose bool) error {
	state, err := st.BackgroundState()
	if err != nil {
		return err
	}
	stopped := false
	// Only signal a pid that still looks like our syncer (recent heartbeat),
	// so a pid reused after a reboot is never killed.
	if backgroundLive(state, time.Now()) && processAlive(state.PID) {
		if err := terminateProcess(state.PID); err != nil {
			return fmt.Errorf("stop background sync (pid %d): %w", state.PID, err)
		}
		for i := 0; i < 40 && processAlive(state.PID); i++ {
			time.Sleep(100 * time.Millisecond)
		}
		stopped = true
	}
	if err := st.SetMetas(map[string]string{
		store.MetaBgEnabled:     "0",
		store.MetaBgPID:         "",
		store.MetaBgLastError:   "",
		store.MetaBgLastErrorAt: "",
		store.MetaBgErrorKind:   "",
	}); err != nil {
		return err
	}
	if verbose {
		if stopped {
			fmt.Printf("stopped background sync (pid %d)\n", state.PID)
		} else {
			fmt.Println("background sync was not running")
		}
	}
	return nil
}

func newSyncDaemonCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var interval time.Duration
	cmd := &cobra.Command{
		Use:    "daemon",
		Args:   cobra.NoArgs,
		Hidden: true, // started by `snake sync start`
		Short:  "Run the background sync loop in the foreground",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			pid := strconv.Itoa(os.Getpid())
			defer func() {
				// Clear our pid on the way out (unless a newer syncer took over).
				if st, err := app.store.BackgroundState(); err == nil && strconv.Itoa(st.PID) == pid {
					_ = app.store.SetMetas(map[string]string{store.MetaBgPID: ""})
				}
			}()
			session, err := app.auth.ResolveSession()
			if err != nil {
				recordBackgroundError(app.store, store.BgErrorSync, err)
				return err
			}
			vault, err := bitwarden.Open(ctx, "", nil)
			if err != nil {
				recordBackgroundError(app.store, store.BgErrorSession, err)
				return err
			}
			if err := app.store.SetMetas(map[string]string{store.MetaBgPID: pid}); err != nil {
				return err
			}
			logf("background sync started (pid %s, every %s)", pid, interval)
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				if err := backgroundRunOnce(ctx, app, vault, session.AccessKey); errors.Is(err, errSessionGone) {
					logf("stopping: %v", err)
					return err
				}
				select {
				case <-ctx.Done():
					logf("background sync stopped")
					return nil
				case <-ticker.C:
				}
			}
		}),
	}
	cmd.Flags().DurationVar(&interval, "interval", defaultSyncInterval, "time between syncs")
	return cmd
}

// backgroundRunOnce performs one background sync and records the outcome.
// It returns errSessionGone when the vault can no longer be used, which
// ends the daemon.
func backgroundRunOnce(ctx context.Context, app *app, vault statusVault, accessKey []byte) error {
	now := func() string { return strconv.FormatInt(time.Now().UnixMilli(), 10) }
	_ = app.store.SetMetas(map[string]string{store.MetaBgHeartbeatAt: now()})

	status, err := vault.Status(ctx)
	if err != nil {
		recordBackgroundError(app.store, store.BgErrorSync, err)
		logf("sync failed: %v", err)
		return err
	}
	if status != bitwarden.StatusUnlocked {
		recordBackgroundError(app.store, store.BgErrorSession, errSessionGone)
		return errSessionGone
	}
	release, err := app.store.AcquireSyncLock(syncLockLease)
	if errors.Is(err, store.ErrSyncLocked) {
		logf("skipped: another sync is running")
		return nil
	}
	if err != nil {
		recordBackgroundError(app.store, store.BgErrorSync, err)
		return err
	}
	defer release()

	report, err := syncer.Run(ctx, app.store, vault, accessKey, syncOptions(app.cfg, false, false))
	if err == nil {
		if failed := report.Failed(); len(failed) > 0 {
			err = fmt.Errorf("%d record(s) could not be synced; first: %v", len(failed), failed[0].Err)
		}
	}
	if err != nil {
		recordBackgroundError(app.store, store.BgErrorSync, err)
		logf("sync failed: %v", err)
		return err
	}
	_ = app.store.SetMetas(map[string]string{
		store.MetaBgLastOKAt:    now(),
		store.MetaBgLastError:   "",
		store.MetaBgLastErrorAt: "",
		store.MetaBgErrorKind:   "",
	})
	logf("synced: pulled %d, pushed %d, deleted %d, unchanged %d",
		report.Count(syncer.PullCreate, syncer.PullUpdate),
		report.Count(syncer.PushCreate, syncer.PushUpdate, syncer.PushDelete),
		report.Count(syncer.PullDelete, syncer.DeleteDuplicate),
		report.Count(syncer.Noop, syncer.Refresh))
	return nil
}

func recordBackgroundError(st *store.Store, kind string, err error) {
	_ = st.SetMetas(map[string]string{
		store.MetaBgLastError:   firstLine(err.Error()),
		store.MetaBgLastErrorAt: strconv.FormatInt(time.Now().UnixMilli(), 10),
		store.MetaBgErrorKind:   kind,
	})
}

// backgroundLive reports whether the syncer's heartbeat is recent enough
// that it is presumably still running.
func backgroundLive(st store.BackgroundState, now time.Time) bool {
	interval := st.Interval
	if interval <= 0 {
		interval = defaultSyncInterval
	}
	return st.PID > 0 && st.HeartbeatAt > 0 &&
		now.Sub(time.UnixMilli(st.HeartbeatAt)) <= 2*interval+time.Minute
}

// backgroundWarnings explains what is wrong with background sync, if it is
// enabled and not healthy. alive checks whether a pid is running.
func backgroundWarnings(st store.BackgroundState, now time.Time, alive func(int) bool) []string {
	if !st.Enabled {
		return nil
	}
	if st.ErrorKind == store.BgErrorSession && st.LastErrorAt >= st.LastOKAt {
		return []string{fmt.Sprintf("background sync stopped %s: %s. Run `snake sync start` to unlock again.",
			ago(now, st.LastErrorAt), st.LastError)}
	}
	if !backgroundLive(st, now) || !alive(st.PID) {
		seen := "never ran"
		if st.HeartbeatAt > 0 {
			seen = "last ran " + ago(now, st.HeartbeatAt)
		}
		return []string{fmt.Sprintf("background sync is not running (%s). Run `snake sync start`.", seen)}
	}
	if st.LastError != "" && st.LastErrorAt > st.LastOKAt {
		last := "never succeeded"
		if st.LastOKAt > 0 {
			last = "last success " + ago(now, st.LastOKAt)
		}
		return []string{fmt.Sprintf("background sync failed %s (%s): %s. See `snake sync status`.",
			ago(now, st.LastErrorAt), last, st.LastError)}
	}
	return nil
}

// warnBackgroundSync prints background sync warnings to stderr.
func warnBackgroundSync(st *store.Store) {
	state, err := st.BackgroundState()
	if err != nil {
		return
	}
	for _, w := range backgroundWarnings(state, time.Now(), processAlive) {
		fmt.Fprintln(os.Stderr, "warning: "+w)
	}
}

func syncOptions(cfg config.Config, dryRun, force bool) syncer.Options {
	var exclude []string
	if !cfg.Bitwarden.SyncClip {
		exclude = []string{"clip"}
	}
	return syncer.Options{
		DryRun:            dryRun,
		Force:             force,
		Folder:            cfg.Bitwarden.FolderName(),
		ExcludeNamespaces: exclude,
	}
}

func openSyncLog() (string, *os.File, error) {
	home, err := config.Home()
	if err != nil {
		return "", nil, err
	}
	path := filepath.Join(home, "sync.log")
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if info, err := os.Stat(path); err == nil && info.Size() > maxSyncLogBytes {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	return path, f, err
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().Format(time.RFC3339), fmt.Sprintf(format, args...))
}

func envWithout(name string) []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, name+"=") {
			out = append(out, kv)
		}
	}
	return out
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func ago(now time.Time, millis int64) string {
	d := now.Sub(time.UnixMilli(millis)).Round(time.Second)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}
