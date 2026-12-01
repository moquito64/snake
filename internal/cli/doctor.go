package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"snake/internal/bitwarden"
	"snake/internal/config"
	"snake/internal/store"
)

type checkLevel int

const (
	levelOK checkLevel = iota
	levelInfo
	levelWarn
	levelFail
)

func (l checkLevel) String() string {
	return [...]string{"ok", "info", "warn", "FAIL"}[l]
}

type checkResult struct {
	Level  checkLevel
	Name   string
	Detail string
}

func newDoctorCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var offline bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Args:  cobra.NoArgs,
		Short: "Check this machine's snake setup and say what to fix",
		Long: "Check the snake home, database, identity key, Bitwarden CLI and login, clock\n" +
			"skew against the Bitwarden server, sync and background sync. Exits non-zero\n" +
			"if anything is broken. --offline skips the clock check (the only network call\n" +
			"besides what bw itself does).",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			results := runDoctor(ctx, app, offline)
			failed := printDoctor(cmd.OutOrStdout(), results)
			if failed > 0 {
				return fmt.Errorf("%d problem(s) need fixing", failed)
			}
			return nil
		}),
	}
	cmd.Flags().BoolVar(&offline, "offline", false, "skip the clock check against the Bitwarden server")
	return cmd
}

func printDoctor(w io.Writer, results []checkResult) int {
	failed := 0
	for _, r := range results {
		fmt.Fprintf(w, "%-6s %-12s %s\n", "["+r.Level.String()+"]", r.Name, r.Detail)
		if r.Level == levelFail {
			failed++
		}
	}
	return failed
}

func runDoctor(ctx context.Context, app *app, offline bool) []checkResult {
	var out []checkResult
	add := func(level checkLevel, name, format string, args ...any) {
		out = append(out, checkResult{level, name, fmt.Sprintf(format, args...)})
	}

	add(levelInfo, "snake", "%s (%s/%s)", Version, runtime.GOOS, runtime.GOARCH)

	// Home and database.
	home, err := config.Home()
	if err != nil {
		add(levelFail, "home", "%v", err)
		return out
	}
	if info, err := os.Stat(home); err == nil && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		add(levelWarn, "home", "%s is mode %o; run: chmod 700 %s", home, info.Mode().Perm(), home)
	} else {
		add(levelOK, "home", "%s", home)
	}
	keys, _ := app.store.ListSecrets("")
	add(levelOK, "database", "schema v%d, %d key(s)", store.SchemaVersion, len(keys))

	// Identity: present, private, and able to decrypt this database.
	idPath := app.cfg.Identity
	if expanded, err := expandHome(idPath); err == nil {
		idPath = expanded
	}
	if info, err := os.Stat(idPath); err != nil {
		add(levelFail, "identity", "%s missing; create it with: ssh-keygen -t ed25519 -f %s", idPath, idPath)
	} else {
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			add(levelWarn, "identity", "%s is mode %o; run: chmod 600 %s", idPath, info.Mode().Perm(), idPath)
		}
		if _, err := app.auth.RequireIdentitySession(); err != nil {
			add(levelFail, "identity", "%s can't open this database: %v (is this the key the database was created with?)", idPath, err)
		} else {
			add(levelOK, "identity", "%s unlocks this database", idPath)
		}
	}

	// Bitwarden CLI and login.
	bwPath, err := exec.LookPath("bw")
	var bwStatus bitwarden.StatusInfo
	if err != nil {
		add(levelWarn, "bw", "Bitwarden CLI not found on PATH; sync needs it: https://bitwarden.com/help/cli/")
	} else {
		bw := &bitwarden.CLI{Bin: bwPath, Session: strings.TrimSpace(os.Getenv("BW_SESSION"))}
		if v, err := bw.Version(ctx); err == nil {
			add(levelOK, "bw", "%s (%s)", v, bwPath)
		} else {
			add(levelFail, "bw", "%s doesn't run: %v", bwPath, err)
		}
		bwStatus, err = bw.StatusInfo(ctx)
		server := bwStatus.ServerURL
		if server == "" {
			server = "bitwarden.com"
		}
		switch {
		case err != nil:
			add(levelFail, "bw login", "bw status failed: %v", err)
		case bwStatus.Status == bitwarden.StatusUnlocked:
			add(levelOK, "bw login", "unlocked as %s on %s", bwStatus.UserEmail, server)
		case bwStatus.Status == bitwarden.StatusLocked:
			add(levelInfo, "bw login", "logged in as %s on %s, vault locked; snake sync will ask for the master password", bwStatus.UserEmail, server)
		case bwStatus.Status == bitwarden.StatusUnauthenticated:
			add(levelWarn, "bw login", "not logged in; snake sync will log in with your API key (BW_CLIENTID/BW_CLIENTSECRET)")
		default:
			add(levelWarn, "bw login", "unexpected status %q", bwStatus.Status)
		}
	}

	// Clock: last-write-wins needs clocks that roughly agree.
	if !offline {
		server := bwStatus.ServerURL
		if server == "" {
			server = "https://vault.bitwarden.com"
		}
		if skew, err := clockSkew(ctx, server); err != nil {
			add(levelWarn, "clock", "couldn't compare with %s: %v", server, err)
		} else if skew > 2*time.Minute || skew < -2*time.Minute {
			add(levelWarn, "clock", "this machine is %s off from %s; newest-wins sync relies on correct clocks (enable NTP)", skew.Round(time.Second), server)
		} else {
			add(levelOK, "clock", "within %s of %s", absDuration(skew).Round(time.Second), server)
		}
	}

	// Sync state.
	last, _ := app.store.LastSyncAt()
	records, _ := app.store.ListSyncRecords()
	pending := 0
	for _, r := range records {
		if r.Pending() && !(r.Namespace == "clip" && !app.cfg.Bitwarden.SyncClip) {
			pending++
		}
	}
	switch {
	case last == 0:
		add(levelWarn, "sync", "never synced; run: snake sync --dry-run, then snake sync")
	case pending > 0:
		add(levelInfo, "sync", "last sync %s, %d local change(s) not pushed yet (folder %q)", ago(time.Now(), last), pending, app.cfg.Bitwarden.FolderName())
	default:
		add(levelOK, "sync", "last sync %s, nothing pending (folder %q)", ago(time.Now(), last), app.cfg.Bitwarden.FolderName())
	}

	bg, _ := app.store.BackgroundState()
	if warnings := backgroundWarnings(bg, time.Now(), processAlive); len(warnings) > 0 {
		for _, w := range warnings {
			add(levelWarn, "background", "%s", w)
		}
	} else if bg.Enabled {
		add(levelOK, "background", "running every %s", bg.Interval)
	} else {
		add(levelInfo, "background", "off; snake sync start keeps this machine synced every 5m")
	}

	// Clipboard tools for snake clip.
	switch runtime.GOOS {
	case "linux":
		if !hasAnyCommand("xclip", "wl-copy") {
			add(levelInfo, "clipboard", "neither xclip nor wl-copy found; snake clip won't work")
		} else {
			add(levelOK, "clipboard", "available")
		}
	case "darwin":
		if !hasAnyCommand("pbcopy") {
			add(levelInfo, "clipboard", "pbcopy not found; snake clip won't work")
		}
	}
	return out
}

// clockSkew returns local time minus the server's Date header.
func clockSkew(ctx context.Context, url string) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return 0, err
	}
	before := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	serverTime, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return 0, fmt.Errorf("no usable Date header")
	}
	// Compare against the midpoint of the request; Date has 1s resolution.
	local := before.Add(time.Since(before) / 2)
	return local.Sub(serverTime), nil
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func hasAnyCommand(names ...string) bool {
	for _, n := range names {
		if _, err := exec.LookPath(n); err == nil {
			return true
		}
	}
	return false
}

func expandHome(path string) (string, error) {
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}
