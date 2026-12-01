package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

type Config struct {
	Identity  string    `json:"identity"`
	Bitwarden Bitwarden `json:"bitwarden"`
}

// DefaultBitwardenFolder is the folder snake keeps its items in.
const DefaultBitwardenFolder = "snake"

// Bitwarden holds sync settings.
type Bitwarden struct {
	// Folder holding snake's items; DefaultBitwardenFolder if empty.
	Folder string `json:"folder,omitempty"`
	// SyncClip includes the clip database in sync (off by default: it
	// changes often and images rarely fit in a note).
	SyncClip bool `json:"sync_clip,omitempty"`
}

// FolderName returns the configured folder or the default.
func (b Bitwarden) FolderName() string {
	if f := strings.TrimSpace(b.Folder); f != "" {
		return f
	}
	return DefaultBitwardenFolder
}

// Home returns the snake data directory: $SNAKE_HOME if set, else ~/.snake.
func Home() (string, error) {
	if dir := strings.TrimSpace(os.Getenv("SNAKE_HOME")); dir != "" {
		return filepath.Abs(dir)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".snake"), nil
}

func Path() (string, error) {
	home, err := Home()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "config.json"), nil
}

func Load() (Config, error) {
	path, err := Path()
	if err != nil {
		return Config{}, err
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Config{}, nil
	}
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Save writes the config atomically (temp file + rename) so a crash mid-write
// cannot leave a truncated config.json behind.
func Save(cfg Config) error {
	path, err := Path()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".config-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
