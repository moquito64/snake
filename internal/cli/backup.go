package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"snake/internal/config"
	"snake/internal/store"
)

func newBackupCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var (
		outDir string
		keep   int
	)
	cmd := &cobra.Command{
		Use:   "backup",
		Args:  cobra.NoArgs,
		Short: "Write a consistent copy of the database (and config)",
		Long: "Write a consistent copy of the database, including changes still in the\n" +
			"SQLite WAL, plus config.json.\n\n" +
			"By default it goes to <snake home>/backups/<timestamp>-snake-backup/, keeping the\n" +
			"newest --keep of those (other backup folders are never removed). Values stay\n" +
			"encrypted: restoring needs the same identity key (~/.ssh/id_snake).\n\n" +
			"To restore, stop any running `snake ui`, then copy the backup's\n" +
			"db.sqlite over <snake home>/db.sqlite and delete db.sqlite-wal/-shm.",
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			dir := outDir
			rotate := dir == ""
			if rotate {
				dir = filepath.Join(app.store.BackupsDir(), time.Now().Format("20060102-150405")+store.BackupSuffix)
			}
			if err := app.store.Backup(filepath.Join(dir, "db.sqlite")); err != nil {
				return err
			}
			if err := copyConfig(dir); err != nil {
				return err
			}
			fmt.Println(dir)
			if rotate {
				removed, err := store.RotateBackups(app.store.BackupsDir(), keep)
				for _, path := range removed {
					fmt.Fprintf(os.Stderr, "removed old backup %s\n", path)
				}
				if err != nil {
					return err
				}
			}
			return nil
		}),
	}
	cmd.Flags().StringVar(&outDir, "out", "", "write the backup into this directory instead (no rotation)")
	cmd.Flags().IntVar(&keep, "keep", 10, "number of `snake backup` backups to keep (0 = keep all)")
	return cmd
}

// copyConfig copies config.json into dir, if it exists.
func copyConfig(dir string) error {
	path, err := config.Path()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "config.json"), data, 0o600)
}
