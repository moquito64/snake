package config

import (
	"path/filepath"
	"testing"
)

func TestHomeHonorsSnakeHome(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SNAKE_HOME", dir)
	home, err := Home()
	if err != nil || home != dir {
		t.Fatalf("Home() = %q, %v; want %q", home, err, dir)
	}
	path, _ := Path()
	if path != filepath.Join(dir, "config.json") {
		t.Fatalf("Path() = %q", path)
	}
	if err := Save(Config{Identity: "~/.ssh/id_test"}); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load()
	if err != nil || cfg.Identity != "~/.ssh/id_test" {
		t.Fatalf("round trip: %+v, %v", cfg, err)
	}
}
