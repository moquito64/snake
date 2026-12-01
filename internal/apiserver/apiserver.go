// Package apiserver provides a local HTTP API over the snake store.
// It backs `snake ui`, which serves it on loopback with a random per-launch
// token. Every request needs the bearer token.
package apiserver

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	snakecrypto "snake/internal/crypto"
	"snake/internal/store"
)

// Server serves the snake REST API over the local store.
type Server struct {
	st           *store.Store
	accessKey    []byte
	token        string
	allowedHosts map[string]bool
}

// New creates a Server. Requests must carry "Authorization: Bearer <token>";
// with an empty token every request is rejected.
func New(st *store.Store, accessKey []byte, token string) *Server {
	return &Server{st: st, accessKey: accessKey, token: token}
}

// WithAllowedHosts restricts requests to these Host header values (e.g.
// "127.0.0.1:6060"). This blocks DNS-rebinding attacks, where a web page on
// another origin re-points its hostname at the loopback listener.
func (s *Server) WithAllowedHosts(hosts ...string) *Server {
	s.allowedHosts = make(map[string]bool, len(hosts))
	for _, h := range hosts {
		s.allowedHosts[strings.ToLower(h)] = true
	}
	return s
}

// Handler returns the http.Handler for the API routes.
// All routes are prefixed with /api/.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/namespaces", s.withAuth(s.handleNamespaces))
	mux.HandleFunc("GET /api/secrets", s.withAuth(s.handleListSecrets))
	mux.HandleFunc("GET /api/secrets/{namespace}/{key}", s.withAuth(s.handleGetSecret))
	mux.HandleFunc("PUT /api/secrets/{namespace}/{key}", s.withAuth(maxBody(4*1024*1024, s.handlePutSecret)))
	mux.HandleFunc("DELETE /api/secrets/{namespace}/{key}", s.withAuth(s.handleDeleteSecret))
	mux.HandleFunc("GET /api/clip", s.withAuth(s.handleGetClip))
	mux.HandleFunc("POST /api/clip", s.withAuth(maxBody(4*1024*1024, s.handlePostClip)))

	return mux
}

// --- auth middleware ---

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.allowedHosts != nil && !s.allowedHosts[strings.ToLower(r.Host)] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		bearer := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		if s.token == "" || !strings.HasPrefix(authz, "Bearer ") ||
			subtle.ConstantTimeCompare([]byte(bearer), []byte(s.token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// --- handlers ---

func (s *Server) handleNamespaces(w http.ResponseWriter, r *http.Request) {
	ns, err := s.st.ListNamespaces()
	if err != nil {
		apiError(w, err, http.StatusInternalServerError)
		return
	}
	if ns == nil {
		ns = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"namespaces": ns})
}

func (s *Server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var (
		records []store.SecretMeta
		err     error
	)
	if q != "" {
		records, err = s.st.FindSecrets(q)
	} else {
		ns := strings.TrimSpace(r.URL.Query().Get("ns"))
		records, err = s.st.ListSecrets(ns)
	}
	if err != nil {
		apiError(w, err, http.StatusInternalServerError)
		return
	}

	type item struct {
		Namespace string `json:"namespace"`
		Key       string `json:"key"`
		UpdatedAt int64  `json:"updated_at"`
	}
	out := make([]item, 0, len(records))
	for _, rec := range records {
		out = append(out, item{
			Namespace: rec.Namespace,
			Key:       rec.Key,
			UpdatedAt: rec.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": out})
}

func (s *Server) handleGetSecret(w http.ResponseWriter, r *http.Request) {
	namespace := r.PathValue("namespace")
	key := r.PathValue("key")
	s.serveDecrypted(w, namespace, key)
}

func (s *Server) handlePutSecret(w http.ResponseWriter, r *http.Request) {
	namespace := r.PathValue("namespace")
	key := r.PathValue("key")
	s.storeEncrypted(w, r, namespace, key)
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	namespace := r.PathValue("namespace")
	key := r.PathValue("key")
	err := s.st.SoftDeleteSecret(namespace, key, time.Now().UTC().UnixMilli())
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrSecretNotFound) {
			status = http.StatusNotFound
		}
		apiError(w, err, status)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleGetClip(w http.ResponseWriter, r *http.Request) {
	s.serveDecrypted(w, "clip", "latest")
}

func (s *Server) handlePostClip(w http.ResponseWriter, r *http.Request) {
	s.storeEncrypted(w, r, "clip", "latest")
}

// --- shared helpers ---

func (s *Server) serveDecrypted(w http.ResponseWriter, namespace, key string) {
	rec, err := s.st.GetActiveSecret(namespace, key)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrSecretNotFound) {
			status = http.StatusNotFound
		}
		apiError(w, err, status)
		return
	}
	plaintext, err := snakecrypto.Decrypt(s.accessKey, rec.Value)
	if err != nil {
		apiError(w, err, http.StatusInternalServerError)
		return
	}
	ct := rec.ContentType
	if ct == "" {
		ct = "text/plain"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)
	w.Write(plaintext) //nolint:errcheck
}

func (s *Server) storeEncrypted(w http.ResponseWriter, r *http.Request, namespace, key string) {
	defer r.Body.Close()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if isMaxBytesError(err, &maxErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		apiError(w, err, http.StatusBadRequest)
		return
	}

	// Determine content type: honour the request header, fall back to sniffing.
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if idx := strings.Index(ct, ";"); idx != -1 {
		ct = strings.TrimSpace(ct[:idx])
	}
	if ct == "" || ct == "application/octet-stream" {
		ct = store.DetectContentType(body, key)
	}

	ciphertext, err := snakecrypto.Encrypt(s.accessKey, body)
	if err != nil {
		apiError(w, err, http.StatusInternalServerError)
		return
	}
	if err := s.st.UpsertSecret(namespace, key, ciphertext, time.Now().UTC().UnixMilli(), ct); err != nil {
		apiError(w, err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stored"})
}

// --- util ---

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body) //nolint:errcheck
}

func apiError(w http.ResponseWriter, err error, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()}) //nolint:errcheck
}

func maxBody(max int64, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, max)
		next(w, r)
	}
}

func isMaxBytesError(err error, target **http.MaxBytesError) bool {
	if err == nil {
		return false
	}
	if mbe, ok := err.(*http.MaxBytesError); ok {
		if target != nil {
			*target = mbe
		}
		return true
	}
	return false
}
