package cli

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	snakecrypto "snake/internal/crypto"
	"snake/internal/store"
)

// ExitError carries a child process's exit code back to main.
type ExitError struct{ Code int }

func (e *ExitError) Error() string { return fmt.Sprintf("exit status %d", e.Code) }

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type envMapping struct {
	Name, KeySpec, Source string
}

func newRunCmd(withApp func(func(*cobra.Command, []string, *app) error) func(*cobra.Command, []string) error) *cobra.Command {
	var (
		mappings []string
		files    []string
		fromDBs  []string
		noTrim   bool
		redact   bool
	)
	cmd := &cobra.Command{
		Use:   "run [flags] -- <command> [args...]",
		Short: "Run a command with secrets in its environment",
		Long: "Run a command with secrets in its environment, so they never land in shell\n" +
			"history, exported variables or .env files.\n\n" +
			"  snake run -e TF_VAR_token=demo-api-token -- terraform plan\n" +
			"  snake run -f .snake.env -- terraform apply\n" +
			"  snake run --from @work -- ./deploy.sh      # every key in db work\n\n" +
			"An env file has one VAR=key[@db] per line (# comments, optional \"export \").\n" +
			"--from names variables after the keys: upper-cased, other characters become _.\n" +
			"Later sources override earlier ones: --from, then -f, then -e.\n" +
			"One trailing newline is trimmed from values unless --no-trim is given.\n\n" +
			"--redact replaces each injected value in the command's stdout and stderr\n" +
			"with [REDACTED:VAR]. Values shorter than 4 bytes are not redacted. The\n" +
			"command then writes to pipes rather than your terminal, so it may turn off\n" +
			"colours or buffer its output differently.",
		Args: cobra.MinimumNArgs(1),
		RunE: withApp(func(cmd *cobra.Command, args []string, app *app) error {
			if cmd.ArgsLenAtDash() != 0 {
				return errors.New("put the command after --, e.g. snake run -e VAR=key -- mycmd")
			}
			var all []envMapping
			for _, db := range fromDBs {
				ns, err := store.ParseNamespaceSpec(db)
				if err != nil {
					return err
				}
				records, err := app.store.ListSecrets(ns)
				if err != nil {
					return err
				}
				if len(records) == 0 {
					return fmt.Errorf("--from %s: no keys in database %q", db, ns)
				}
				for _, rec := range records {
					all = append(all, envMapping{
						Name:    envNameForKey(rec.Key),
						KeySpec: store.FormatKey(rec.Namespace, rec.Key),
						Source:  "--from " + db,
					})
				}
			}
			for _, f := range files {
				m, err := parseEnvFile(f)
				if err != nil {
					return err
				}
				all = append(all, m...)
			}
			for _, raw := range mappings {
				m, err := parseEnvMapping(raw, "-e")
				if err != nil {
					return err
				}
				all = append(all, m)
			}
			if len(all) == 0 {
				return errors.New("no secrets selected; use -e VAR=key, -f FILE or --from @db")
			}
			session, err := app.auth.ResolveSession()
			if err != nil {
				return err
			}
			env, err := resolveEnv(app.store, session.AccessKey, all, !noTrim)
			if err != nil {
				return err
			}
			return runWithEnv(cmd, args, env, redact)
		}),
	}
	cmd.Flags().StringArrayVarP(&mappings, "env", "e", nil, "VAR=key[@db] to set (repeatable)")
	cmd.Flags().StringArrayVarP(&files, "env-file", "f", nil, "file of VAR=key[@db] lines (repeatable)")
	cmd.Flags().StringArrayVar(&fromDBs, "from", nil, "export every key in @db as a variable (repeatable)")
	cmd.Flags().BoolVar(&noTrim, "no-trim", false, "keep a trailing newline in values")
	cmd.Flags().BoolVar(&redact, "redact", false, "replace injected values in the command's output with [REDACTED:VAR] (values under 4 bytes are left alone)")
	_ = cmd.RegisterFlagCompletionFunc("from", completeDBs)
	return cmd
}

func parseEnvMapping(raw, source string) (envMapping, error) {
	name, spec, ok := strings.Cut(strings.TrimSpace(raw), "=")
	name, spec = strings.TrimSpace(name), strings.TrimSpace(spec)
	if !ok || name == "" || spec == "" {
		return envMapping{}, fmt.Errorf("%s: %q: expected VAR=key[@db]", source, raw)
	}
	if !envNameRE.MatchString(name) {
		return envMapping{}, fmt.Errorf("%s: %q is not a valid variable name", source, name)
	}
	return envMapping{Name: name, KeySpec: spec, Source: source}, nil
}

func parseEnvFile(path string) ([]envMapping, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []envMapping
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		m, err := parseEnvMapping(line, fmt.Sprintf("%s:%d", path, n))
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, sc.Err()
}

// envNameForKey turns a key into a variable name: "demo-api-token" ->
// "DEMO_API_TOKEN".
func envNameForKey(key string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(key) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	name := b.String()
	if name == "" || (name[0] >= '0' && name[0] <= '9') {
		name = "_" + name
	}
	return name
}

// resolveEnv decrypts every mapped secret. All problems are reported at
// once, before anything runs. Later mappings override earlier ones.
func resolveEnv(st *store.Store, accessKey []byte, mappings []envMapping, trim bool) (map[string]string, error) {
	env := map[string]string{}
	var problems []string
	for _, m := range mappings {
		ns, key, err := store.ParseKeySpec(m.KeySpec)
		if err == nil {
			var rec *store.SecretRecord
			rec, err = st.GetActiveSecret(ns, key)
			if err == nil {
				var plain []byte
				plain, err = snakecrypto.Decrypt(accessKey, rec.Value)
				if err == nil {
					if bytes.IndexByte(plain, 0) >= 0 {
						err = errors.New("value contains a NUL byte and can't be an environment variable")
					} else {
						value := string(plain)
						if trim {
							value = strings.TrimSuffix(strings.TrimSuffix(value, "\n"), "\r")
						}
						env[m.Name] = value
					}
				}
			}
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("  %s (%s, from %s): %v", m.Name, m.KeySpec, m.Source, err))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, fmt.Errorf("could not resolve %d variable(s); nothing was run:\n%s", len(problems), strings.Join(problems, "\n"))
	}
	return env, nil
}

func runWithEnv(cmd *cobra.Command, args []string, env map[string]string, redact bool) error {
	child := exec.Command(args[0], args[1:]...)
	child.Env = os.Environ()
	for name, value := range env {
		child.Env = append(child.Env, name+"="+value)
	}
	child.Stdin = os.Stdin
	child.Stdout = cmd.OutOrStdout()
	child.Stderr = os.Stderr
	var redactors []*redactWriter
	if redact {
		// env is exactly what went into child.Env above (after --no-trim).
		// Non-*os.File writers make exec copy through pipes; Wait returns
		// once both copies are done, then the held-back tails are flushed.
		stdout := newRedactWriter(child.Stdout, env)
		stderr := newRedactWriter(child.Stderr, env)
		child.Stdout, child.Stderr = stdout, stderr
		redactors = []*redactWriter{stdout, stderr}
		// A background grandchild that keeps the pipes open must not make
		// snake hang after the command itself has exited.
		child.WaitDelay = 2 * time.Second
	}

	// Ctrl-C reaches the child directly (same process group); snake just
	// keeps running until the child exits. SIGTERM is forwarded.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)

	if err := child.Start(); err != nil {
		return err
	}
	go func() {
		for s := range sigs {
			if s != os.Interrupt {
				_ = child.Process.Signal(s)
			}
		}
	}()
	err := child.Wait()
	for _, r := range redactors {
		_ = r.Close()
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil // command exited 0; only its leftover pipes were cut off
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ExitCode()
		if code < 0 {
			code = 1 // killed by a signal
		}
		return &ExitError{Code: code}
	}
	return err
}
