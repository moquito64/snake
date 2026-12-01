<p align="center">
  <img src="assets/logo.svg" alt="Snake logo" width="160" height="160">
</p>

# Snake

Snake is a local-first secret manager with:

- an encrypted local SQLite vault
- sync between machines through your Bitwarden vault
- a `skate`-style CLI for quick shell use

Local secrets are encrypted at rest. Sync stores each record as a Bitwarden
secure note, protected by Bitwarden's end-to-end encryption.

## Features

- Single binary: `snake`
- Local encrypted store in `~/.snake/db.sqlite` (override the directory with `SNAKE_HOME`)
- Plain JSON config in `~/.snake/config.json`
- Ed25519 identity key at `~/.ssh/id_snake`
- `SNAKE_TOKEN` support for bot/script access to the local vault
- `snake sync` with Bitwarden (`bw` CLI), last write wins, with a `--dry-run` preview

## Setting up a new machine

```bash
ssh-keygen -t ed25519 -f ~/.ssh/id_snake   # each machine has its own key
snake doctor                               # checks everything below, says what to fix
snake sync --dry-run && snake sync         # pulls your secrets from Bitwarden
snake sync start                           # optional: keep syncing every 5 minutes
```

`snake doctor` checks:
- the snake home and database
- that the identity key exists, is private, and can decrypt this database
- that `bw` is installed and logged in
- clock skew against your Bitwarden server (newest-wins sync relies on it; `--offline` skips this)
- sync and background-sync state, and the clipboard tool

It exits non-zero if something is broken.

## Install

Build locally:

```bash
make build
```

The binary will be at:

```bash
bin/snake
```

## Local Usage

Snake supports a `skate`-style surface for local operations.

Store something:

```bash
snake set kitty meow
```

Fetch it:

```bash
snake get kitty
```

List all entries in the default database:

```bash
snake list
```

Use spaces:

```bash
snake set "kitty litter" "smells great"
snake get "kitty litter"
```

Store binary data from stdin:

```bash
snake set profile-pic < my-cute-pic.jpg
snake get profile-pic > here-it-is.jpg
```

Unicode works:

```bash
snake set 猫咪 喵
snake get 猫咪
```

Delete a key with a tombstone:

```bash
snake delete kitty
```

Hard delete it:

```bash
snake delete kitty --purge
```

Search:

```bash
snake find kit
```

## Databases

The primary Snake UX is `key@db`.

- `kitty` means key `kitty` in the default database
- `github@password.db` means key `github` in database `password.db`

Internally Snake stores data as `database + key`, but you usually do not need to think about that.

Store something in a named database:

```bash
snake set github@password.db secret123
```

Fetch it:

```bash
snake get github@password.db
```

List one database:

```bash
snake list @password.db
```

List known databases:

```bash
snake list-dbs
```

Keys containing `@` (such as email addresses): the **last** `@` separates the
database, so `snake set me@gmail.com x` stores key `me` in database `gmail.com`.
Snake prints a note when that creates a new database. To keep the `@` in the
key, escape it or name the database explicitly:

```bash
snake set 'me\@gmail.com' secret        # key "me@gmail.com" in the default db
snake set 'me\@gmail.com@work' secret   # same key in db "work"
snake get --db default me@gmail.com     # --db takes the key literally (set/get/delete)
```

`list` and `find` print such keys escaped (`me\@gmail.com`), so the output can be
pasted back. `get` and `delete` also fall back to the literal key in the default
db when `key@db` doesn't exist.

Compatibility note: Snake also accepts explicit `db/key` syntax:

```bash
snake set personal/test hello
snake get personal/test
```

## `list` Flags

List keys only:

```bash
snake list -k
```

List values only:

```bash
snake list -v
```

Reverse order:

```bash
snake list -r
```

Custom delimiter:

```bash
snake list -d ","
```

Show binary values as base64:

```bash
snake list -b
```

Example:

```bash
snake set penelope marmalade
snake set christian tacos
snake set muesli cereal
snake list | xargs -n 2 printf '%s loves %s.\n'
```

## Web UI and HTTP API

```bash
snake ui                 # opens http://127.0.0.1:6060 in your browser
snake ui --no-open       # prints the link instead
```

Every `snake ui` launch creates a random token. The browser receives it in the
link (`#token=…`, a URL fragment that is never sent to the server). Without
the token the API refuses every request, so other web pages and local
processes can't read your secrets. Requests whose `Host` isn't localhost are
also rejected, which blocks DNS-rebinding attacks. Restarting `snake ui`
invalidates the old tab; open the new link.

## Running commands with secrets

`snake run` puts secrets into one command's environment, so they don't end up
in shell history, exported variables or `.env` files:

```bash
snake run -e TF_VAR_demo_token=demo-api-token -- terraform plan
snake run -e DNS_TOKEN=dns-api-token -e VM_TOKEN=hypervisor-token -- ./deploy.sh
snake run --from @work -- ./script.sh     # every key in db work: api-key -> API_KEY
```

Or keep the mapping next to the project in a file (it names keys, not values,
so it's safe to commit):

```bash
# .snake.env
TF_VAR_demo_token=demo-api-token
export DNS_API_TOKEN=dns-api-token
```

```bash
snake run -f .snake.env -- terraform apply
```

- Later sources win: `--from`, then `-f`, then `-e`.
- One trailing newline is trimmed from each value (`echo x | snake set k` stores
  one); `--no-trim` keeps it.
- If any key is missing, snake lists all of them and runs nothing.
- The command's exit code is passed through.

By default the command's output goes straight to your terminal, so anything
that prints a variable (`env`, `set -x`, debug logging) shows the secret.
`--redact` replaces each injected value in its stdout and stderr with
`[REDACTED:VAR]`:

```bash
snake run --redact -e TF_VAR_demo_token=demo-api-token -- terraform plan
```

- It redacts exactly what was injected, so with `--no-trim` the trailing
  newline is part of what gets matched.
- Values shorter than 4 bytes are not redacted, since they'd mangle ordinary
  output.
- A value split across two writes is still caught. Output is held back only
  while it could still be the start of a value, and is flushed when the
  command exits.
- Overlapping values are matched longest first.
- The command writes to pipes instead of your terminal, so it may turn off
  colours, buffer its output in larger chunks or refuse to run interactively.
- It catches values printed as-is only, not encoded ones (base64, URL-escaped,
  JSON-quoted with escapes and so on).

## Identity

Snake requires an Ed25519 identity key.

Generate it if needed:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/id_snake
```

If you use another location:

```bash
snake config set-identity ~/.ssh/id_snake
```

You can also override it with:

- `--identity`
- `SNAKE_IDENTITY`

## Config

Show config:

```bash
snake config show
```

Set identity path:

```bash
snake config set-identity ~/.ssh/id_snake
```

Set the Bitwarden folder (default `snake`):

```bash
snake config set-bw-folder snake
```

Include the `clip` database in sync (off by default):

```bash
snake config set-sync-clip true
```

`SNAKE_HOME` moves both `db.sqlite` and `config.json` (default `~/.snake`):

```bash
SNAKE_HOME=/tmp/snake-test snake list
```

## Sync with Bitwarden

Snake syncs through your Bitwarden vault using the official
[Bitwarden CLI](https://bitwarden.com/help/cli/) (`bw`, must be on `PATH`).

Preview first, then sync:

```bash
snake sync --dry-run
snake sync
```

Other options:

```bash
snake sync -v        # also list records that are already in sync
snake sync --force   # take Bitwarden's copy for every key on both sides
snake sync status    # offline: last sync time and pending local changes
```

### Background sync

```bash
snake sync start                 # unlock once, then sync now and every 5 minutes
snake sync start --interval 15m
snake sync status                # includes background state and problems
snake sync stop
```

`snake sync start` unlocks Bitwarden (asking for your master password if
needed) and launches a background process. The Bitwarden session lives only in
that process's memory, never on disk. So background sync stops on reboot or
logout, or if the vault gets locked or logged out (for example after
`bw lock`, or a password change elsewhere).

When background sync has stopped or is failing, **every snake command prints
a warning** to stderr with the reason and the fix (usually `snake sync start`).
A failing run is retried on the next interval. If the session is gone, the
background process exits, since it can't unlock without you. Its log is
`~/.snake/sync.log`.

Only one sync runs at a time. A manual `snake sync` waits for a background run
in progress.

### Unlocking

`snake sync` needs an unlocked vault. In order:

1. If `BW_SESSION` is set and valid, it is used.
2. If `bw` is not logged in, snake logs in with your
   [personal API key](https://bitwarden.com/help/personal-api-key/):
   `BW_CLIENTID` and `BW_CLIENTSECRET` from the environment, or you are
   prompted for them.
3. You are prompted (hidden input) for the master password, and snake runs
   `bw unlock`. The password reaches `bw` through its environment, never
   its command line.

The session key lives in memory for that one run. It is never written to
disk or config. To unlock once and reuse the session in a shell:

```bash
eval "$(snake sync unlock)"
```

Without a terminal (cron, scripts), set `BW_SESSION` or sync fails with
an explanation.

### How records are stored

- One **secure note** per record in the `snake` folder, named
  `snake/<db>/<key>`.
- Notes hold the value. Printable text is stored as-is. Binary data, or
  text with carriage returns, is stored as base64.
- Hidden custom fields: `snake_db`, `snake_key`, `snake_content_type`,
  `snake_encoding` (`text`|`base64`), `snake_updated_at`, `snake_deleted_at`
  (unix ms).
- Snake finds its items by folder and fields, so other notes in the folder
  are ignored.

### Merge rules

- **Last write wins**, comparing the later of updated/deleted time.
- If the timestamps are equal but the content differs, Bitwarden's copy wins.
- **Deletes are tombstones**: the note stays, emptied, with `snake_deleted_at`
  set. Snake never relies on Bitwarden's trash, which is purged after 30 days.
- **Editing a note in Bitwarden** (web/app) is picked up: the item's revision
  time counts as the update time, and snake rewrites `snake_updated_at`.
- **Moving a note to the Bitwarden trash** deletes the secret in snake. Snake
  then restores the item as a tombstone note so other machines also see the
  delete.
- If an item snake created was removed permanently, the local value is
  pushed again.
- If two items exist for the same key, the newest wins and the others are
  moved to the trash.
- Local tombstones are purged after 90 days, but only once they have been
  pushed.
- `snake delete --purge` on a synced key only removes it locally, so it comes
  back on the next sync. Use `snake delete` to delete it everywhere.

### Limits

Bitwarden notes hold at most 10,000 *encrypted* characters, which is
**7,439 bytes** of plaintext (about 5.4 KB of binary after base64). Larger
values are not synced. `snake sync` reports them and exits non-zero, and the
other records still sync. Attachments are not supported yet.

### Trust model

Values are stored locally encrypted with a key derived from `~/.ssh/id_snake`.
Each machine has its own key, so values are decrypted before they are sent to
Bitwarden. In the vault they are protected by Bitwarden's end-to-end
encryption (your master password), not by snake's key. Anyone who can unlock
your Bitwarden vault can read your snake secrets.

### Migrating an existing database

Whenever a new `snake` opens an older database, it upgrades the schema in place
(additive, nothing is rewritten). Beforehand it writes a consistent snapshot to
`~/.snake/backups/<timestamp>-pre-v<N>/db.sqlite`.

## History

Whenever a value is overwritten or deleted, by `set`, `delete`, a sync pull,
`restore` or the web UI, the old value is kept (encrypted) in local history.
The last 20 versions per key are kept.

```bash
snake history kitty          # versions with dates and what replaced them
snake history kitty -v       # ...with values
snake get --version 2 kitty  # print a previous value
snake restore kitty          # make version 1 current again (works for deleted keys too)
snake restore kitty 3
```

A restore is a new change, so it syncs to your other machines. History itself
stays on this machine. If a sync overwrites a local change you hadn't synced
yet, `snake sync` says so and the value is in history. `snake delete --purge`
erases a key's history too.

## Backups

```bash
snake backup              # -> ~/.snake/backups/<timestamp>-snake-backup/
snake backup --keep 5     # keep only the 5 newest snake backups
snake backup --out /mnt/usb/snake   # write elsewhere (no rotation)
```

A backup is a consistent copy of `db.sqlite` (it includes changes still in
the SQLite WAL, which copying the file doesn't) plus `config.json`. Rotation
only removes folders created by `snake backup`. Values stay encrypted, so
restoring needs the same `~/.ssh/id_snake`. To restore, stop `snake ui`,
copy the backup's `db.sqlite` over `~/.snake/db.sqlite`, and delete
`db.sqlite-wal`/`db.sqlite-shm`.

## Tokens

Create a local bot/script token:

```bash
snake tokens create
```

List tokens:

```bash
snake tokens list
```

Rotate a token:

```bash
snake tokens rotate <token-id>
```

Revoke a token:

```bash
snake tokens delete <token-id>
```

Tokens live for 180 days by default; pass `--ttl` to `tokens create` for a
custom lifetime (e.g. `--ttl 720h`).

Use a token:

```bash
SNAKE_TOKEN=... snake get kitty
SNAKE_TOKEN=... snake set deploy-key abc123
```

## Security Model

- Local values are encrypted at rest with AES-256-GCM
- The local encryption key is derived from your Ed25519 private key via HKDF-SHA256
- Sync goes through Bitwarden; values in the vault are protected by Bitwarden's
  end-to-end encryption (see [Trust model](#trust-model))
- Bitwarden credentials (session, master password, API key) are passed to `bw`
  only through its environment and are never persisted by snake

## Version and Shell Completion

Print the build version:

```bash
snake version
```

Generate completion for your shell (bash, zsh, fish, powershell):

```bash
snake completion zsh > "${fpath[1]}/_snake"   # zsh example
```

See `snake completion <shell> --help` for per-shell install instructions.

Completion includes your key names for `get`/`set`/`delete` and `@db` names for
`list` and `--db`. Key names aren't encrypted, so this works without unlocking.

## Current Command Summary

Local:

```bash
snake set
snake get
snake list
snake list-dbs
snake find
snake delete
snake clip push|pull
snake run
snake history
snake restore
snake ui
snake backup
snake doctor
```

Sync:

```bash
snake sync [--dry-run] [--force] [-v]
snake sync start|stop
snake sync status
snake sync unlock
```

Config and tokens:

```bash
snake config show
snake config set-identity
snake config set-bw-folder
snake config set-sync-clip
snake tokens create
snake tokens list
snake tokens rotate
snake tokens delete
```
