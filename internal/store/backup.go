package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

// BackupSuffix marks backup directories created by `snake backup`. Only
// these are ever removed by RotateBackups; manual and pre-migration backups
// are left alone.
const BackupSuffix = "-snake-backup"

var rotatableBackup = regexp.MustCompile(`^\d{8}-\d{6}` + regexp.QuoteMeta(BackupSuffix) + `$`)

// BackupsDir is the backups directory next to the database.
func (s *Store) BackupsDir() string {
	return filepath.Join(filepath.Dir(s.path), "backups")
}

// Backup writes a consistent copy of the database to dest (which must not
// exist) with VACUUM INTO. Unlike copying the file, this includes changes
// still in the WAL.
func (s *Store) Backup(dest string) error {
	if _, err := os.Stat(dest); err == nil {
		return fmt.Errorf("backup %s already exists", dest)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	if _, err := s.db.Exec(`VACUUM INTO ?`, dest); err != nil {
		return err
	}
	return os.Chmod(dest, 0o600)
}

// RotateBackups keeps the newest keep `snake backup` directories in dir and
// removes older ones, returning the removed paths. keep <= 0 removes nothing.
func RotateBackups(dir string, keep int) ([]string, error) {
	if keep <= 0 {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() && rotatableBackup.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // timestamp prefix sorts chronologically
	if len(names) <= keep {
		return nil, nil
	}
	var removed []string
	for _, name := range names[:len(names)-keep] {
		path := filepath.Join(dir, name)
		if err := os.RemoveAll(path); err != nil {
			return removed, err
		}
		removed = append(removed, path)
	}
	return removed, nil
}
