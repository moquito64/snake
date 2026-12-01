# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
make build       # Build binary to bin/snake
make test        # Run all tests (go test ./...)
make dist        # Build cross-platform binaries (linux-amd64, darwin-arm64, windows-amd64)
```

Run a single test package: `go test ./internal/crypto/...`
Run a single test: `go test ./internal/crypto/... -run TestEncrypt`

Never point tests or manual runs at the real `~/.snake` or a real Bitwarden vault: use `SNAKE_HOME=<scratch dir>`, and `bwtest.FakeVault` (or a fake `bw` script first on `PATH` with `BW_SESSION` unset).

## Architecture

Snake is a CLI-based local-first secret manager. Sync between machines goes through Bitwarden via the `bw` CLI.

### Layers

**CLI** (`internal/cli/`): Cobra commands. `root.go` holds the local commands (`set`, `get`, `list`, `list-dbs`, `find`, `delete`, `tokens`, `config`, `clip`, `ui`). `sync.go` holds `sync`, `sync status` and `sync unlock`. `background.go` holds `sync start`/`stop` and the hidden `sync daemon`, a detached loop that gets BW_SESSION only via its env. Each run records heartbeat/ok/error in the `meta` table (`store/lock.go`), and `withApp` prints `backgroundWarnings` before every command. A lease-based sync lock in `meta` serializes manual and background syncs. Detaching and pid checks per OS are in `proc_unix.go`/`proc_windows.go`. `backup.go` holds `backup`. Errors are printed once by `cmd/snake/main.go` (`SilenceErrors`). Argument and flag errors get the usage line appended. In key specs the last unescaped `@` separates the db, `\@` escapes a literal `@`, and `--db` on set/get/delete takes the key literally.

**API server** (`internal/apiserver/`): REST over the store, served by `snake ui` with a random per-launch token, passed to the page in the URL fragment, plus a localhost `Host` allowlist. Every request needs the Bearer token.

**Store** (`internal/store/`): SQLite via `modernc.org/sqlite`. Holds encrypted secret blobs addressed as `key@db` (the default db if omitted). The data dir is `$SNAKE_HOME` or `~/.snake` (`config.Home()`). The schema version lives in `PRAGMA user_version` (`SchemaVersion`). Before migrating an existing DB, it is snapshotted with `VACUUM INTO` to `backups/<ts>-pre-vN/` (`backup.go`: `Backup`, `RotateBackups`). Rotation only touches `*-snake-backup` dirs. The DB files are chmod 0600 on open. `history.go`: schema v3 `secret_history`. Every value-replacing write (`UpsertSecret`, `SoftDeleteSecret`, `ApplyRemote`, `RestoreSecret`) archives the previous live value in the same transaction, capped at `HistoryLimit` per key. `PurgeSecret` erases history. `sync.go` holds the Bitwarden bookkeeping columns (`bw_item_id`, `bw_revision`, `synced_at`), the `meta` table, and tombstone GC. Once sync is in use, GC only purges tombstones that have already been pushed.

**Auth** (`internal/auth/auth.go`): loads the Ed25519 identity, wraps/unwraps the random access key, and manages local tokens (`SNAKE_TOKEN`).

**Config** (`internal/config/config.go`): JSON at `$SNAKE_HOME/config.json`. Holds the identity path and `bitwarden.folder` (default `snake`) / `bitwarden.sync_clip` (default false).

**Crypto** (`internal/crypto/`): AES-256-GCM (`crypto.go`) and HKDF-SHA256 helpers (`kdf.go`).

**Bitwarden** (`internal/bitwarden/`): the `Vault` interface. `CLI` runs `bw --nointeraction`. Item JSON goes over stdin (base64). Session, master password and API key are passed only via the child's env. `Open()` uses BW_SESSION, falling back to API-key login plus a prompted unlock. `bwtest.FakeVault` is the in-memory test double. `MaxNoteBytes`/`CheckNoteSize` enforce Bitwarden's 10k encrypted-char note limit.

**Syncer** (`internal/syncer/`):
- `merge.go`: `ShouldApplyRemote`, last write wins on max(updated_at, deleted_at).
- `codec.go`: record ⇄ secure note (`snake_*` custom fields; notes are text or base64).
- `plan.go`: a pure `Plan()` that produces actions (pull/push create/update/delete, link, delete-duplicate, noop, error).
- `sync.go`: `Run()` executes the plan. Dry run performs no writes.

Notable rules:
- An edit in the Bitwarden UI is detected through `revisionDate` and then restamped.
- An item moved to the trash is restored as a tombstone note.
- Duplicate items for the same key: the newest wins.

### Security model

- Secrets are encrypted at rest (AES-256-GCM). The access key is wrapped by a key derived from the Ed25519 identity via HKDF.
- Values are decrypted locally and stored in Bitwarden as plaintext notes, protected by Bitwarden's end-to-end encryption.
- snake never persists Bitwarden credentials.
