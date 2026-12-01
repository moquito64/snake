package apiserver

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	snakecrypto "snake/internal/crypto"
	"snake/internal/store"
)

func newTestServer(t *testing.T, token string) (*Server, []byte) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	key, err := snakecrypto.RandomKey()
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := snakecrypto.Encrypt(key, []byte("meow"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSecret("default", "kitty", cipher, 1, "text/plain"); err != nil {
		t.Fatal(err)
	}
	return New(st, key, token), key
}

func do(h http.Handler, method, host, path, auth string, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = host
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAuthRequired(t *testing.T) {
	srv, _ := newTestServer(t, "s3cret")
	h := srv.Handler()
	cases := []struct {
		auth string
		want int
	}{
		{"", http.StatusUnauthorized},
		{"Bearer wrong", http.StatusUnauthorized},
		{"s3cret", http.StatusUnauthorized},
		{"Bearer s3cret", http.StatusOK},
	}
	for _, tc := range cases {
		if rec := do(h, "GET", "127.0.0.1:6060", "/api/secrets/default/kitty", tc.auth, ""); rec.Code != tc.want {
			t.Errorf("auth %q: status %d, want %d", tc.auth, rec.Code, tc.want)
		}
	}
	rec := do(h, "GET", "x", "/api/secrets/default/kitty", "Bearer s3cret", "")
	if rec.Body.String() != "meow" {
		t.Fatalf("body = %q", rec.Body.String())
	}
}

func TestEmptyTokenRejectsEverything(t *testing.T) {
	srv, _ := newTestServer(t, "")
	h := srv.Handler()
	for _, auth := range []string{"", "Bearer ", "Bearer x"} {
		if rec := do(h, "GET", "127.0.0.1", "/api/namespaces", auth, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("auth %q: status %d", auth, rec.Code)
		}
	}
}

func TestAllowedHostsBlockRebinding(t *testing.T) {
	srv, _ := newTestServer(t, "tok")
	h := srv.WithAllowedHosts("127.0.0.1:6060", "localhost:6060").Handler()
	if rec := do(h, "GET", "evil.example.com:6060", "/api/namespaces", "Bearer tok", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("rebinding host: status %d, want 403", rec.Code)
	}
	if rec := do(h, "GET", "LOCALHOST:6060", "/api/namespaces", "Bearer tok", ""); rec.Code != http.StatusOK {
		t.Fatalf("localhost: status %d", rec.Code)
	}
}

func TestPutGetDeleteAndNotFound(t *testing.T) {
	srv, _ := newTestServer(t, "tok")
	h := srv.Handler()
	auth := "Bearer tok"
	if rec := do(h, "PUT", "h", "/api/secrets/work/api", auth, "value"); rec.Code != http.StatusOK {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	if rec := do(h, "GET", "h", "/api/secrets/work/api", auth, ""); rec.Body.String() != "value" {
		t.Fatalf("get: %q", rec.Body)
	}
	if rec := do(h, "DELETE", "h", "/api/secrets/work/api", auth, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec := do(h, "GET", "h", "/api/secrets/work/api", auth, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("get deleted: %d", rec.Code)
	}
	if rec := do(h, "PUT", "h", "/api/secrets/work/big", auth, strings.Repeat("x", 4*1024*1024+1)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized put: %d", rec.Code)
	}
}
