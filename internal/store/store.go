package store

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"snake/internal/config"
)

var ErrSecretNotFound = errors.New("secret not found")

type SecretRecord struct {
	Namespace   string
	Key         string
	Value       []byte
	ContentType string
	UpdatedAt   int64
	DeletedAt   *int64
}

type TokenRecord struct {
	ID               string
	TokenHash        string
	WrappedAccessKey []byte
	ExpiresAt        time.Time
	CreatedAt        time.Time
}

type SecretMeta struct {
	Namespace string
	Key       string
	UpdatedAt int64
	DeletedAt *int64
}

type Store struct {
	db   *sql.DB
	path string
}

// SchemaVersion is the current schema version, tracked in PRAGMA user_version.
//
//	v1: secrets/tokens/identity_key (plus relay-era sync_state)
//	v2: Bitwarden sync columns on secrets, meta table, sync_state dropped
//	v3: secret_history (previous values, local only)
const SchemaVersion = 3

// OpenDefault opens db.sqlite in the snake home directory ($SNAKE_HOME or
// ~/.snake).
func OpenDefault() (*Store, error) {
	root, err := config.Home()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	return Open(filepath.Join(root, "db.sqlite"))
}

func Open(path string) (*Store, error) {
	// busy_timeout lets concurrent writers (e.g. `snake ui` + the CLI) wait
	// instead of failing immediately with SQLITE_BUSY. Pragmas are set via the
	// DSN so they apply to every connection in the pool.
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	st := &Store{db: db, path: path}
	if err := st.init(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := restrictPermissions(path); err != nil {
		_ = db.Close()
		return nil, err
	}
	return st, nil
}

// restrictPermissions makes the database and its WAL/SHM files private to the
// owner. Values are encrypted, but key names and timestamps are not.
func restrictPermissions(path string) error {
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(p, 0o600); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("restrict permissions on %s: %w", p, err)
		}
	}
	return nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) init() error {
	version, err := s.userVersion()
	if err != nil {
		return err
	}
	if version < SchemaVersion {
		// Snapshot existing data before any migration touches it. VACUUM INTO
		// produces a consistent copy that includes un-checkpointed WAL content.
		if err := s.backupBeforeMigration(version); err != nil {
			return fmt.Errorf("pre-migration backup failed (no changes made): %w", err)
		}
	}
	if err := s.migrateLegacySecretsSchema(); err != nil {
		return err
	}
	if err := s.migrateContentTypeColumn(); err != nil {
		return err
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS secrets (
			namespace TEXT NOT NULL,
			key TEXT NOT NULL,
			value BLOB NOT NULL,
			updated_at INTEGER NOT NULL,
			deleted_at INTEGER NULL,
			content_type TEXT NOT NULL DEFAULT 'text/plain',
			PRIMARY KEY(namespace, key)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_secrets_namespace ON secrets(namespace);`,
		`CREATE INDEX IF NOT EXISTS idx_secrets_updated_at ON secrets(updated_at);`,
		`CREATE TABLE IF NOT EXISTS tokens (
			id TEXT PRIMARY KEY,
			token_hash TEXT NOT NULL UNIQUE,
			wrapped_access_key BLOB NOT NULL,
			expires_at TEXT NOT NULL,
			created_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_tokens_expires_at ON tokens(expires_at);`,
		`CREATE TABLE IF NOT EXISTS identity_key (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			salt BLOB NOT NULL,
			wrapped_access_key BLOB NOT NULL
		);`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return err
		}
	}
	if version < 2 {
		if err := s.migrateV2(); err != nil {
			return fmt.Errorf("schema migration to v2: %w", err)
		}
	}
	if version < 3 {
		if err := s.migrateV3(); err != nil {
			return fmt.Errorf("schema migration to v3: %w", err)
		}
	}
	return nil
}

func (s *Store) userVersion() (int, error) {
	var v int
	err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v)
	return v, err
}

// backupBeforeMigration writes a consistent copy of an existing, non-empty
// database to <dir>/backups/<timestamp>-pre-v<SchemaVersion>/db.sqlite.
func (s *Store) backupBeforeMigration(fromVersion int) error {
	exists, err := s.tableExists("secrets")
	if err != nil || !exists {
		return err
	}
	hasData, err := s.HasAnySecret()
	if err != nil || !hasData {
		return err
	}
	dir := filepath.Join(s.BackupsDir(),
		fmt.Sprintf("%s-pre-v%d", time.Now().Format("20060102-150405"), SchemaVersion))
	dest := filepath.Join(dir, "db.sqlite")
	if err := s.Backup(dest); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "snake: upgrading database schema v%d -> v%d; backup written to %s\n", fromVersion, SchemaVersion, dest)
	return nil
}

// migrateV2 adds Bitwarden sync bookkeeping. Additive only: existing secrets
// keep their values and timestamps.
func (s *Store) migrateV2() (err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	for _, col := range []struct{ name, def string }{
		{"bw_item_id", "TEXT NULL"},
		{"bw_revision", "TEXT NULL"},
		{"synced_at", "INTEGER NULL"},
	} {
		has, cerr := columnExistsTx(tx, "secrets", col.name)
		if cerr != nil {
			return cerr
		}
		if !has {
			if _, err = tx.Exec(`ALTER TABLE secrets ADD COLUMN ` + col.name + ` ` + col.def); err != nil {
				return err
			}
		}
	}
	for _, stmt := range []string{
		`DROP TABLE IF EXISTS sync_state`,
		`CREATE TABLE IF NOT EXISTS meta (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		`PRAGMA user_version = 2`,
	} {
		if _, err = tx.Exec(stmt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) migrateLegacySecretsSchema() error {
	exists, err := s.tableExists("secrets")
	if err != nil || !exists {
		return err
	}
	hasNamespace, err := s.columnExists("secrets", "namespace")
	if err != nil || hasNamespace {
		return err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	if _, err = tx.Exec(`ALTER TABLE secrets RENAME TO secrets_legacy`); err != nil {
		return err
	}
	if _, err = tx.Exec(
		`CREATE TABLE secrets (
			namespace TEXT NOT NULL,
			key TEXT NOT NULL,
			value BLOB NOT NULL,
			updated_at INTEGER NOT NULL,
			deleted_at INTEGER NULL,
			PRIMARY KEY(namespace, key)
		)`,
	); err != nil {
		return err
	}

	rows, err := tx.Query(`SELECT key, ciphertext, updated_at FROM secrets_legacy`)
	if err != nil {
		return err
	}
	defer rows.Close()

	insertStmt, err := tx.Prepare(`INSERT INTO secrets(namespace, key, value, updated_at, deleted_at) VALUES(?, ?, ?, ?, NULL)`)
	if err != nil {
		return err
	}
	defer insertStmt.Close()

	for rows.Next() {
		var path string
		var ciphertext []byte
		var updatedAtRaw string
		if err = rows.Scan(&path, &ciphertext, &updatedAtRaw); err != nil {
			return err
		}
		namespace, key, parseErr := ParseSecretPath(path)
		if parseErr != nil {
			namespace = "legacy"
			key = strings.ReplaceAll(path, "/", "_")
		}
		updatedAt := legacyTimestampToMillis(updatedAtRaw)
		if _, err = insertStmt.Exec(namespace, key, ciphertext, updatedAt); err != nil {
			return err
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if _, err = tx.Exec(`DROP TABLE secrets_legacy`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) migrateContentTypeColumn() error {
	exists, err := s.tableExists("secrets")
	if err != nil || !exists {
		return err // table not yet created — CREATE TABLE below will include the column
	}
	hasCol, err := s.columnExists("secrets", "content_type")
	if err != nil || hasCol {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE secrets ADD COLUMN content_type TEXT NOT NULL DEFAULT 'text/plain'`)
	return err
}

func (s *Store) tableExists(name string) (bool, error) {
	row := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name)
	var count int
	if err := row.Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *Store) columnExists(table, column string) (bool, error) {
	return columnExistsTx(s.db, table, column)
}

func columnExistsTx(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, table, column string) (bool, error) {
	rows, err := q.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid        int
			name       string
			dataType   string
			notNull    int
			defaultV   any
			primaryKey int
		)
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultV, &primaryKey); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

func legacyTimestampToMillis(value string) int64 {
	if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return parsed.UTC().UnixMilli()
	}
	if parsed, err := time.Parse(time.RFC3339, value); err == nil {
		return parsed.UTC().UnixMilli()
	}
	return time.Now().UTC().UnixMilli()
}

// UpsertSecret stores a value; the value it replaces goes to history.
func (s *Store) UpsertSecret(namespace, key string, value []byte, updatedAt int64, contentType string) error {
	return s.upsertSecret(namespace, key, value, updatedAt, contentType, HistorySet)
}

func (s *Store) upsertSecret(namespace, key string, value []byte, updatedAt int64, contentType, reason string) error {
	if contentType == "" {
		contentType = "text/plain"
	}
	return s.withTx(func(tx *sql.Tx) error {
		if err := archiveTx(tx, namespace, key, reason); err != nil {
			return err
		}
		_, err := tx.Exec(
			`INSERT INTO secrets(namespace, key, value, updated_at, deleted_at, content_type)
		 VALUES(?, ?, ?, ?, NULL, ?)
		 ON CONFLICT(namespace, key) DO UPDATE SET
		 value = excluded.value,
		 updated_at = excluded.updated_at,
		 deleted_at = NULL,
		 content_type = excluded.content_type`,
			namespace, key, value, updatedAt, contentType,
		)
		return err
	})
}

func (s *Store) GetSecret(namespace, key string) (*SecretRecord, error) {
	row := s.db.QueryRow(
		`SELECT namespace, key, value, updated_at, deleted_at, content_type
		 FROM secrets
		 WHERE namespace = ? AND key = ?`,
		namespace, key,
	)
	return scanSecret(row)
}

func (s *Store) GetActiveSecret(namespace, key string) (*SecretRecord, error) {
	rec, err := s.GetSecret(namespace, key)
	if errors.Is(err, ErrSecretNotFound) || (err == nil && rec.DeletedAt != nil) {
		return nil, fmt.Errorf("%s: %w", FormatKey(namespace, key), ErrSecretNotFound)
	}
	if err != nil {
		return nil, err
	}
	return rec, nil
}

// SoftDeleteSecret turns a secret into a tombstone; its last value goes to
// history so it can be restored.
func (s *Store) SoftDeleteSecret(namespace, key string, deletedAt int64) error {
	return s.withTx(func(tx *sql.Tx) error {
		if err := archiveTx(tx, namespace, key, HistoryDelete); err != nil {
			return err
		}
		res, err := tx.Exec(
			`UPDATE secrets
			 SET deleted_at = ?, value = zeroblob(0)
			 WHERE namespace = ? AND key = ?`,
			deletedAt, namespace, key,
		)
		if err != nil {
			return err
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if rows == 0 {
			return fmt.Errorf("%s: %w", FormatKey(namespace, key), ErrSecretNotFound)
		}
		return nil
	})
}

// PurgeSecret hard-deletes a secret and its history.
func (s *Store) PurgeSecret(namespace, key string) error {
	return s.withTx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM secrets WHERE namespace = ? AND key = ?`, namespace, key)
		if err != nil {
			return err
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if rows == 0 {
			return fmt.Errorf("%s: %w", FormatKey(namespace, key), ErrSecretNotFound)
		}
		_, err = tx.Exec(`DELETE FROM secret_history WHERE namespace = ? AND key = ?`, namespace, key)
		return err
	})
}

func (s *Store) withTx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *Store) ListSecrets(namespace string) ([]SecretMeta, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if namespace == "" {
		rows, err = s.db.Query(
			`SELECT namespace, key, updated_at, deleted_at
			 FROM secrets
			 WHERE deleted_at IS NULL
			 ORDER BY namespace, key`,
		)
	} else {
		rows, err = s.db.Query(
			`SELECT namespace, key, updated_at, deleted_at
			 FROM secrets
			 WHERE namespace = ? AND deleted_at IS NULL
			 ORDER BY namespace, key`,
			namespace,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMetaRows(rows)
}

// ListSecretsFull returns active secrets with their values in a single query,
// avoiding a per-record lookup when the caller needs to decrypt each value.
func (s *Store) ListSecretsFull(namespace string) ([]SecretRecord, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if namespace == "" {
		rows, err = s.db.Query(
			`SELECT namespace, key, value, updated_at, deleted_at, content_type
			 FROM secrets
			 WHERE deleted_at IS NULL
			 ORDER BY namespace, key`,
		)
	} else {
		rows, err = s.db.Query(
			`SELECT namespace, key, value, updated_at, deleted_at, content_type
			 FROM secrets
			 WHERE namespace = ? AND deleted_at IS NULL
			 ORDER BY namespace, key`,
			namespace,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []SecretRecord
	for rows.Next() {
		rec, err := scanSecret(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, *rec)
	}
	return records, rows.Err()
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func (s *Store) FindSecrets(query string) ([]SecretMeta, error) {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return s.ListSecrets("")
	}
	escaped := "%" + escapeLike(query) + "%"
	rows, err := s.db.Query(
		`SELECT namespace, key, updated_at, deleted_at
		 FROM secrets
		 WHERE deleted_at IS NULL
		   AND (lower(namespace) LIKE ? ESCAPE '\'
		    OR lower(key) LIKE ? ESCAPE '\'
		    OR lower(namespace || '/' || key) LIKE ? ESCAPE '\')
		 ORDER BY namespace, key`,
		escaped, escaped, escaped,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMetaRows(rows)
}

func (s *Store) InsertToken(rec TokenRecord) error {
	_, err := s.db.Exec(
		`INSERT INTO tokens(id, token_hash, wrapped_access_key, expires_at, created_at)
		 VALUES(?, ?, ?, ?, ?)`,
		rec.ID,
		rec.TokenHash,
		rec.WrappedAccessKey,
		rec.ExpiresAt.UTC().Format(time.RFC3339),
		rec.CreatedAt.UTC().Format(time.RFC3339),
	)
	return err
}

func (s *Store) DeleteToken(id string) error {
	res, err := s.db.Exec(`DELETE FROM tokens WHERE id = ?`, id)
	if err != nil {
		return err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return fmt.Errorf("token %q not found", id)
	}
	return nil
}

func (s *Store) GetTokenByHash(tokenHash string) (*TokenRecord, error) {
	row := s.db.QueryRow(
		`SELECT id, token_hash, wrapped_access_key, expires_at, created_at
		 FROM tokens WHERE token_hash = ?`,
		tokenHash,
	)
	return scanToken(row)
}

func (s *Store) GetTokenByID(id string) (*TokenRecord, error) {
	row := s.db.QueryRow(
		`SELECT id, token_hash, wrapped_access_key, expires_at, created_at
		 FROM tokens WHERE id = ?`,
		id,
	)
	return scanToken(row)
}

func (s *Store) ListTokens() ([]TokenRecord, error) {
	rows, err := s.db.Query(
		`SELECT id, token_hash, wrapped_access_key, expires_at, created_at
		 FROM tokens ORDER BY expires_at ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TokenRecord
	for rows.Next() {
		rec, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *rec)
	}
	return out, rows.Err()
}

type SelectionKind int

const (
	SelectAll SelectionKind = iota
	SelectNamespace
	SelectSingle
)

type Selection struct {
	Kind      SelectionKind
	Namespace string
	Key       string
}

const DefaultNamespace = "default"

// ParseSelection parses a sync selector. Accepted forms:
//
//	""       → all secrets
//	"@db"    → all secrets in db
//	"db"     → all secrets in db
//	"key@db" → single secret
//	"db/key" → single secret
func ParseSelection(input string) (Selection, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return Selection{Kind: SelectAll}, nil
	}
	if strings.Contains(input, "/") {
		parts := strings.SplitN(input, "/", 2)
		if parts[0] == "" || parts[1] == "" {
			return Selection{}, errors.New("secret path must be namespace/key")
		}
		return Selection{Kind: SelectSingle, Namespace: parts[0], Key: parts[1]}, nil
	}
	if strings.HasPrefix(input, "@") {
		if len(input) == 1 {
			return Selection{}, errors.New("database name is required after @")
		}
		return Selection{Kind: SelectNamespace, Namespace: input[1:]}, nil
	}
	if at := strings.LastIndex(input, "@"); at != -1 {
		if at == 0 || at == len(input)-1 {
			return Selection{}, errors.New("selector must be key@db")
		}
		return Selection{Kind: SelectSingle, Namespace: input[at+1:], Key: input[:at]}, nil
	}
	return Selection{Kind: SelectNamespace, Namespace: input}, nil
}

func ParseSecretPath(input string) (string, string, error) {
	selection, err := ParseSelection(input)
	if err != nil {
		return "", "", err
	}
	if selection.Kind != SelectSingle {
		return "", "", errors.New("secret path must be namespace/key")
	}
	return selection.Namespace, selection.Key, nil
}

// ParseKeySpec parses "key", "key@db" or "db/key" into (namespace, key).
// The last unescaped "@" separates key and db; write "\@" for a literal "@"
// in a key (e.g. "me\@example.com" is key "me@example.com" in the default db).
func ParseKeySpec(input string) (string, string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", "", errors.New("key is required")
	}
	if strings.Contains(input, "/") {
		namespace, key, err := ParseSecretPath(input)
		return namespace, unescapeKey(key), err
	}
	if strings.HasPrefix(input, "@") {
		return "", "", errors.New("key is required before @db")
	}
	if at := lastUnescapedAt(input); at > 0 && at < len(input)-1 {
		return input[at+1:], unescapeKey(input[:at]), nil
	}
	return DefaultNamespace, unescapeKey(input), nil
}

// KeySpecNamesDB reports whether input selects a database with "@db" (an
// unescaped "@" that ParseKeySpec treats as the separator).
func KeySpecNamesDB(input string) bool {
	input = strings.TrimSpace(input)
	if strings.Contains(input, "/") {
		return false
	}
	at := lastUnescapedAt(input)
	return at > 0 && at < len(input)-1
}

func lastUnescapedAt(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '@' && (i == 0 || s[i-1] != '\\') {
			return i
		}
	}
	return -1
}

func unescapeKey(key string) string {
	return strings.ReplaceAll(key, `\@`, "@")
}

func ParseNamespaceSpec(input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", nil
	}
	if strings.HasPrefix(input, "@") {
		if len(input) == 1 {
			return "", errors.New("database name is required after @")
		}
		return input[1:], nil
	}
	return input, nil
}

// FormatKey renders (namespace, key) in key[@db] form. An "@" inside the key
// is escaped as "\@" so the output can be passed back to ParseKeySpec.
func FormatKey(namespace, key string) string {
	key = strings.ReplaceAll(key, "@", `\@`)
	if namespace == "" || namespace == DefaultNamespace {
		return key
	}
	return key + "@" + namespace
}

func (s *Store) ListNamespaces() ([]string, error) {
	rows, err := s.db.Query(
		`SELECT DISTINCT namespace
		 FROM secrets
		 WHERE deleted_at IS NULL
		 ORDER BY namespace`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var namespace string
		if err := rows.Scan(&namespace); err != nil {
			return nil, err
		}
		out = append(out, namespace)
	}
	return out, rows.Err()
}

func (s *Store) HasAnySecret() (bool, error) {
	row := s.db.QueryRow(`SELECT COUNT(*) FROM secrets`)
	var count int
	if err := row.Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *Store) GetIdentityKey() (salt, wrappedKey []byte, err error) {
	row := s.db.QueryRow(`SELECT salt, wrapped_access_key FROM identity_key WHERE id = 1`)
	if err = row.Scan(&salt, &wrappedKey); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	return salt, wrappedKey, nil
}

func (s *Store) SaveIdentityKey(salt, wrappedKey []byte) error {
	_, err := s.db.Exec(
		`INSERT INTO identity_key(id, salt, wrapped_access_key) VALUES(1, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET salt = excluded.salt, wrapped_access_key = excluded.wrapped_access_key`,
		salt, wrappedKey,
	)
	return err
}

func scanSecret(scanner interface{ Scan(dest ...any) error }) (*SecretRecord, error) {
	var rec SecretRecord
	var deleted sql.NullInt64
	if err := scanner.Scan(&rec.Namespace, &rec.Key, &rec.Value, &rec.UpdatedAt, &deleted, &rec.ContentType); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSecretNotFound
		}
		return nil, err
	}
	if deleted.Valid {
		rec.DeletedAt = &deleted.Int64
	}
	if rec.ContentType == "" {
		rec.ContentType = "text/plain"
	}
	return &rec, nil
}

func scanMetaRows(rows *sql.Rows) ([]SecretMeta, error) {
	var out []SecretMeta
	for rows.Next() {
		var rec SecretMeta
		var deleted sql.NullInt64
		if err := rows.Scan(&rec.Namespace, &rec.Key, &rec.UpdatedAt, &deleted); err != nil {
			return nil, err
		}
		if deleted.Valid {
			rec.DeletedAt = &deleted.Int64
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func scanToken(scanner interface{ Scan(dest ...any) error }) (*TokenRecord, error) {
	var rec TokenRecord
	var expiresAt string
	var createdAt string
	if err := scanner.Scan(&rec.ID, &rec.TokenHash, &rec.WrappedAccessKey, &expiresAt, &createdAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	var err error
	if rec.ExpiresAt, err = time.Parse(time.RFC3339, expiresAt); err != nil {
		return nil, fmt.Errorf("token %s: invalid expires_at %q: %w", rec.ID, expiresAt, err)
	}
	if rec.CreatedAt, err = time.Parse(time.RFC3339, createdAt); err != nil {
		return nil, fmt.Errorf("token %s: invalid created_at %q: %w", rec.ID, createdAt, err)
	}
	return &rec, nil
}

// DetectContentType returns a MIME type for data. If filename has a known
// image extension that takes precedence; otherwise the first 512 bytes are
// sniffed. Falls back to "text/plain" for opaque binary data.
func DetectContentType(data []byte, filename string) string {
	lower := strings.ToLower(filename)
	switch {
	case strings.HasSuffix(lower, ".png"):
		return "image/png"
	case strings.HasSuffix(lower, ".jpg") || strings.HasSuffix(lower, ".jpeg"):
		return "image/jpeg"
	case strings.HasSuffix(lower, ".gif"):
		return "image/gif"
	case strings.HasSuffix(lower, ".webp"):
		return "image/webp"
	case strings.HasSuffix(lower, ".pdf"):
		return "application/pdf"
	}
	sniff := data
	if len(sniff) > 512 {
		sniff = sniff[:512]
	}
	ct := http.DetectContentType(sniff)
	if ct == "application/octet-stream" {
		return ct
	}
	// Strip charset parameter for cleanliness ("text/plain; charset=utf-8" → "text/plain").
	if idx := strings.Index(ct, ";"); idx != -1 {
		ct = strings.TrimSpace(ct[:idx])
	}
	return ct
}

// IsPrintableText reports whether value is valid UTF-8 without control
// characters other than newline, tab and carriage return.
func IsPrintableText(value []byte) bool {
	if !utf8.Valid(value) {
		return false
	}
	for _, r := range string(value) {
		if r == '\n' || r == '\t' || r == '\r' {
			continue
		}
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func nullableInt64(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}
