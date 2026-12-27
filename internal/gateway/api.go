package gateway

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"path/filepath"
	"strconv"
	"time"
)

const apiPort = 18739
const apiAddress = "127.0.0.1:18739"
const apiVersion = 1

func accessToken(home string) (string, error) {
	path := filepath.Join(home, "api-token.json")
	var token string
	err := readPrivate(path, &token)
	if errors.Is(err, fs.ErrNotExist) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return "", errors.New("cannot generate API token")
		}
		token = hex.EncodeToString(key)
		if err := writePrivate(path, token); err != nil {
			return "", errors.New("cannot save private API token")
		}
	} else if err != nil {
		return "", errors.New("cannot read private API token")
	}
	if key, err := hex.DecodeString(token); err != nil || len(key) != 32 {
		return "", errors.New("invalid private API token")
	}
	return token, nil
}

type dispatch func(context.Context, request) (status, bool)

func proof(key []byte, role, nonce string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(role + ":" + nonce))
	return hex.EncodeToString(mac.Sum(nil))
}

func localAPI(token string, command dispatch) *http.Server {
	key, _ := hex.DecodeString(token)
	pending := make(chan struct{}, 8)
	return &http.Server{
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      150 * time.Second,
		IdleTimeout:       10 * time.Second,
		MaxHeaderBytes:    4 << 10,
		ErrorLog:          discardLogger(),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != apiAddress && r.Host != "localhost:"+strconv.Itoa(apiPort) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			credential := r.Header.Get("Authorization")
			w.Header().Set("Cache-Control", "no-store")
			if r.URL.Path == "/v1/identity" {
				nonce := r.Header.Get("X-XLG-Nonce")
				if data, err := hex.DecodeString(nonce); err != nil || len(data) != 32 ||
					subtle.ConstantTimeCompare([]byte(credential), []byte("Bearer "+proof(key, "client", nonce))) != 1 {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				if r.Method != http.MethodGet {
					w.Header().Set("Allow", http.MethodGet)
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				sendJSON(w, http.StatusOK, struct {
					Proof string `json:"proof"`
				}{proof(key, "server", nonce)})
				return
			}
			if subtle.ConstantTimeCompare([]byte(credential), []byte("Bearer "+token)) != 1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			method, action := "", ""
			switch r.URL.Path {
			case "/v1/status", "/v1/version", "/v1/profiles":
				method, action = http.MethodGet, "_snapshot"
			case "/v1/diagnostics":
				method, action = http.MethodGet, "diagnostics"
			case "/v1/settings":
				method, action = http.MethodGet, "_snapshot"
				if r.Method == http.MethodPost {
					method, action = http.MethodPost, "configure"
				}
			case "/v1/start", "/v1/stop", "/v1/restart", "/v1/check", "/v1/import", "/v1/select", "/v1/chains", "/v1/delete", "/v1/probe", "/v1/profile":
				method, action = http.MethodPost, r.URL.Path[len("/v1/"):]
			default:
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.Method != method {
				w.Header().Set("Allow", method)
				if r.URL.Path == "/v1/settings" {
					w.Header().Set("Allow", "GET, POST")
				}
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxJSON)
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			requiresData := action == "configure" || action == "import" || action == "select" || action == "chains" || action == "delete" || action == "probe" || action == "profile"
			if requiresData != (len(body) != 0) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			select {
			case pending <- struct{}{}:
				defer func() { <-pending }()
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			s, ok := command(r.Context(), request{Schema: schema, Action: action, Data: body})
			if !ok {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			sendJSON(w, http.StatusOK, s)
		}),
	}
}

func sendJSON(w http.ResponseWriter, code int, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(code)
	_, _ = w.Write(data)
}
