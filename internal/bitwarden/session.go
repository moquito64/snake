package bitwarden

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Status values reported by `bw status`.
const (
	StatusUnauthenticated = "unauthenticated"
	StatusLocked          = "locked"
	StatusUnlocked        = "unlocked"
)

// StatusInfo is the output of `bw status`.
type StatusInfo struct {
	ServerURL string `json:"serverUrl"`
	LastSync  string `json:"lastSync"`
	UserEmail string `json:"userEmail"`
	Status    string `json:"status"`
}

// StatusInfo runs `bw status`.
func (c *CLI) StatusInfo(ctx context.Context) (StatusInfo, error) {
	out, err := c.run(ctx, nil, nil, "status")
	if err != nil {
		return StatusInfo{}, err
	}
	var st StatusInfo
	if err := json.Unmarshal(out, &st); err != nil {
		return StatusInfo{}, fmt.Errorf("bw status: unexpected output: %w", err)
	}
	return st, nil
}

// Status runs `bw status` and returns the vault status.
func (c *CLI) Status(ctx context.Context) (string, error) {
	st, err := c.StatusInfo(ctx)
	return st.Status, err
}

// Version runs `bw --version`.
func (c *CLI) Version(ctx context.Context) (string, error) {
	out, err := c.run(ctx, nil, nil, "--version")
	return strings.TrimSpace(string(out)), err
}

// LoginAPIKey logs in with a personal API key. The credentials are passed to
// bw only through its environment.
func (c *CLI) LoginAPIKey(ctx context.Context, clientID, clientSecret string) error {
	_, err := c.run(ctx, nil, []string{"BW_CLIENTID=" + clientID, "BW_CLIENTSECRET=" + clientSecret}, "login", "--apikey")
	return err
}

const passwordEnv = "SNAKE_BW_PASSWORD"

// Unlock unlocks the vault with the master password and stores the new
// session key on c. The password is passed through the child's environment
// (--passwordenv), never argv.
func (c *CLI) Unlock(ctx context.Context, password []byte) error {
	out, err := c.run(ctx, nil, []string{passwordEnv + "=" + string(password)}, "unlock", "--passwordenv", passwordEnv, "--raw")
	if err != nil {
		return err
	}
	session := strings.TrimSpace(string(out))
	if session == "" {
		return errors.New("bw unlock returned no session key")
	}
	c.Session = session
	return nil
}

// Prompter reads a value from the user without echo. It is nil when no
// terminal is available.
type Prompter func(label string) ([]byte, error)

// ErrLocked is returned by Open when the vault is locked and there is no way
// to prompt for the master password.
var ErrLocked = errors.New("Bitwarden vault is locked; run interactively to be prompted for the master password, " +
	`or export BW_SESSION (e.g. eval "$(snake sync unlock)")`)

// Open returns a CLI with an unlocked vault:
//  1. BW_SESSION from the environment, if it is valid;
//  2. otherwise log in with the API key (BW_CLIENTID/BW_CLIENTSECRET, or
//     prompted) if needed, then unlock with the prompted master password.
//
// The resulting session lives only on the returned CLI.
func Open(ctx context.Context, bin string, prompt Prompter) (*CLI, error) {
	c := &CLI{Bin: bin, Session: strings.TrimSpace(os.Getenv("BW_SESSION"))}
	status, err := c.Status(ctx)
	if err != nil {
		return nil, err
	}
	if status == StatusUnlocked {
		return c, nil
	}
	if status == StatusUnauthenticated {
		clientID := strings.TrimSpace(os.Getenv("BW_CLIENTID"))
		clientSecret := strings.TrimSpace(os.Getenv("BW_CLIENTSECRET"))
		if clientID == "" || clientSecret == "" {
			if prompt == nil {
				return nil, errors.New("not logged in to Bitwarden; set BW_CLIENTID and BW_CLIENTSECRET (personal API key) or run interactively")
			}
			if clientID == "" {
				v, err := prompt("Bitwarden API client_id")
				if err != nil {
					return nil, err
				}
				clientID = strings.TrimSpace(string(v))
			}
			if clientSecret == "" {
				v, err := prompt("Bitwarden API client_secret")
				if err != nil {
					return nil, err
				}
				clientSecret = strings.TrimSpace(string(v))
			}
		}
		if err := c.LoginAPIKey(ctx, clientID, clientSecret); err != nil {
			return nil, err
		}
	} else if status != StatusLocked {
		return nil, fmt.Errorf("unexpected Bitwarden status %q", status)
	}
	if prompt == nil {
		return nil, ErrLocked
	}
	password, err := prompt("Bitwarden master password")
	if err != nil {
		return nil, err
	}
	if len(password) == 0 {
		return nil, errors.New("empty master password; aborted")
	}
	if err := c.Unlock(ctx, password); err != nil {
		return nil, err
	}
	return c, nil
}
