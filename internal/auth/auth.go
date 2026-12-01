package auth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	snakecrypto "snake/internal/crypto"
	"snake/internal/store"

	"golang.org/x/crypto/ssh"
)

const (
	TokenTTL            = 180 * 24 * time.Hour
	Ed25519RequiredHelp = "Snake requires an ed25519 identity key. Run: ssh-keygen -t ed25519 -f ~/.ssh/id_snake"
)

type Session struct {
	Method    string
	AccessKey []byte
	Token     *store.TokenRecord
}

type Identity struct {
	PrivateKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
	Path       string
}

type Service struct {
	store        *store.Store
	identityPath string
}

func NewService(st *store.Store, identityPath string) *Service {
	return &Service{store: st, identityPath: identityPath}
}

func (s *Service) ResolveSession() (*Session, error) {
	if token := strings.TrimSpace(os.Getenv("SNAKE_TOKEN")); token != "" {
		return s.sessionFromToken(token)
	}
	return s.sessionFromIdentity()
}

func (s *Service) RequireIdentitySession() (*Session, error) {
	return s.sessionFromIdentity()
}

func (s *Service) LoadIdentity() (*Identity, error) {
	path, err := expandPath(s.identityPath)
	if err != nil {
		return nil, err
	}
	privateKeyPEM, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("identity key %s does not exist; create one with: ssh-keygen -t ed25519 -f %s", path, path)
		}
		return nil, err
	}
	raw, err := ssh.ParseRawPrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	var privateKey ed25519.PrivateKey
	switch value := raw.(type) {
	case ed25519.PrivateKey:
		privateKey = value
	case *ed25519.PrivateKey:
		privateKey = *value
	default:
		return nil, errors.New(Ed25519RequiredHelp)
	}
	return &Identity{
		PrivateKey: privateKey,
		PublicKey:  privateKey.Public().(ed25519.PublicKey),
		Path:       path,
	}, nil
}

func (s *Service) sessionFromIdentity() (*Session, error) {
	identity, err := s.LoadIdentity()
	if err != nil {
		return nil, err
	}
	salt, wrappedKey, err := s.store.GetIdentityKey()
	if err != nil {
		return nil, err
	}
	if salt == nil {
		// No envelope key stored yet. Determine the access key to wrap:
		// - If secrets already exist in the store, they were encrypted with the
		//   old deterministic key (derived directly from the private key, nil
		//   salt). Wrap that same key so existing secrets remain readable.
		// - If the store is empty this is a fresh install, so generate a random
		//   access key for better security.
		var accessKey []byte
		hasSecrets, countErr := s.store.HasAnySecret()
		if countErr != nil {
			return nil, countErr
		}
		if hasSecrets {
			// Migration path: wrap the existing deterministic key.
			accessKey, err = snakecrypto.DeriveKeyFromPrivateKeyMaterial(identity.PrivateKey, nil)
			if err != nil {
				return nil, err
			}
		} else {
			// Fresh install: use a random access key.
			accessKey, err = snakecrypto.RandomKey()
			if err != nil {
				return nil, err
			}
		}
		salt, err = snakecrypto.RandomKey()
		if err != nil {
			return nil, err
		}
		wrappingKey, err := snakecrypto.DeriveKeyFromPrivateKeyMaterial(identity.PrivateKey, salt)
		if err != nil {
			return nil, err
		}
		wrappedKey, err = snakecrypto.Encrypt(wrappingKey, accessKey)
		if err != nil {
			return nil, err
		}
		if err := s.store.SaveIdentityKey(salt, wrappedKey); err != nil {
			return nil, err
		}
		return &Session{Method: "identity", AccessKey: accessKey}, nil
	}
	wrappingKey, err := snakecrypto.DeriveKeyFromPrivateKeyMaterial(identity.PrivateKey, salt)
	if err != nil {
		return nil, err
	}
	accessKey, err := snakecrypto.Decrypt(wrappingKey, wrappedKey)
	if err != nil {
		return nil, fmt.Errorf("failed to unwrap identity access key: %w", err)
	}
	return &Session{Method: "identity", AccessKey: accessKey}, nil
}

func (s *Service) sessionFromToken(token string) (*Session, error) {
	sum := sha256.Sum256([]byte(token))
	rec, err := s.store.GetTokenByHash(base64.StdEncoding.EncodeToString(sum[:]))
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, errors.New("invalid snake token")
	}
	if time.Now().After(rec.ExpiresAt) {
		return nil, errors.New("snake token expired")
	}
	tokenKey, err := snakecrypto.DeriveKeyFromToken(token)
	if err != nil {
		return nil, err
	}
	accessKey, err := snakecrypto.Decrypt(tokenKey, rec.WrappedAccessKey)
	if err != nil {
		return nil, errors.New("failed to unwrap access key with token")
	}
	return &Session{Method: "token", AccessKey: accessKey, Token: rec}, nil
}

func (s *Service) ListTokens() ([]store.TokenRecord, error) {
	return s.store.ListTokens()
}

func (s *Service) RotateToken(id string) (string, *store.TokenRecord, error) {
	session, err := s.RequireIdentitySession()
	if err != nil {
		return "", nil, err
	}
	rec, err := s.store.GetTokenByID(id)
	if err != nil {
		return "", nil, err
	}
	if rec == nil {
		return "", nil, fmt.Errorf("token %q not found", id)
	}
	if err := s.store.DeleteToken(id); err != nil {
		return "", nil, err
	}
	return s.createToken(session.AccessKey, TokenTTL)
}

func (s *Service) CreateToken(ttl time.Duration) (string, *store.TokenRecord, error) {
	if ttl <= 0 {
		ttl = TokenTTL
	}
	session, err := s.RequireIdentitySession()
	if err != nil {
		return "", nil, err
	}
	return s.createToken(session.AccessKey, ttl)
}

func (s *Service) DeleteToken(id string) error {
	if _, err := s.RequireIdentitySession(); err != nil {
		return err
	}
	return s.store.DeleteToken(id)
}

func (s *Service) createToken(accessKey []byte, ttl time.Duration) (string, *store.TokenRecord, error) {
	tokenValue, err := randomToken()
	if err != nil {
		return "", nil, err
	}
	tokenKey, err := snakecrypto.DeriveKeyFromToken(tokenValue)
	if err != nil {
		return "", nil, err
	}
	wrappedAccessKey, err := snakecrypto.Encrypt(tokenKey, accessKey)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256([]byte(tokenValue))
	now := time.Now().UTC()
	rec := &store.TokenRecord{
		ID:               shortID(now),
		TokenHash:        base64.StdEncoding.EncodeToString(sum[:]),
		WrappedAccessKey: wrappedAccessKey,
		ExpiresAt:        now.Add(ttl),
		CreatedAt:        now,
	}
	if err := s.store.InsertToken(*rec); err != nil {
		return "", nil, err
	}
	return tokenValue, rec, nil
}

func expandPath(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("identity path is empty")
	}
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}

func randomToken() (string, error) {
	key, err := snakecrypto.RandomKey()
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(key), nil
}

func shortID(now time.Time) string {
	key, err := snakecrypto.RandomKey()
	if err != nil {
		return now.Format("20060102150405")
	}
	return base64.RawURLEncoding.EncodeToString(key[:9])
}
