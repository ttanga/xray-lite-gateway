package gateway

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func apiRequest(handler http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://"+apiAddress+path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func TestLocalAPI(t *testing.T) {
	home := t.TempDir()
	token, err := accessToken(home)
	if err != nil {
		t.Fatal(err)
	}
	if key, err := hex.DecodeString(token); err != nil || len(key) != 32 {
		t.Fatal("token has an invalid size or format")
	}
	if again, err := accessToken(home); err != nil || again != token {
		t.Fatal("token changed on second startup")
	}
	var called []string
	server := localAPI(token, func(_ context.Context, req request) (status, bool) {
		called = append(called, req.Action)
		return status{Schema: schema, APIVersion: apiVersion}, true
	})
	for _, tc := range []struct {
		method, path, credential, body string
		code                           int
	}{
		{"GET", "/v1/status", "", "", 401},
		{"POST", "/v1/start", "incorrect", "", 401},
		{"GET", "/v1/identity", token, "", 401},
		{"GET", "/v1/start", token, "", 405},
		{"GET", "/v1/stop", token, "", 405},
		{"POST", "/v1/shutdown", token, "", 404},
		{"POST", "/v1/cleanup", token, "", 404},
		{"POST", "/v1/exec", token, "", 404},
		{"POST", "/v1/select", token, "", 400},
		{"POST", "/v1/iwlan", token, "", 400},
		{"GET", "/v1/iwlan", token, "", 405},
		{"POST", "/v1/import", token, strings.Repeat("a", maxJSON+1), 413},
		{"GET", "/v1/status", token, "", 200},
		{"POST", "/v1/start", token, "", 200},
		{"POST", "/v1/settings", token, "{}", 200},
	} {
		w := apiRequest(server.Handler, tc.method, tc.path, tc.credential, tc.body)
		if w.Code != tc.code {
			t.Errorf("%s %s returned %d, want %d", tc.method, tc.path, w.Code, tc.code)
		}
		if w.Header().Get("Access-Control-Allow-Origin") != "" || strings.Contains(w.Body.String(), token) {
			t.Fatal("API exposed cross-origin access or the token")
		}
	}
	if strings.Join(called, ",") != "_snapshot,start,configure" {
		t.Fatalf("unexpected commands: %v", called)
	}
	key, _ := hex.DecodeString(token)
	nonce := strings.Repeat("a", 64)
	r := httptest.NewRequest("GET", "http://"+apiAddress+"/v1/identity", nil)
	r.Header.Set("X-XLG-Nonce", nonce)
	r.Header.Set("Authorization", "Bearer "+proof(key, "client", nonce))
	w := httptest.NewRecorder()
	server.Handler.ServeHTTP(w, r)
	var identity struct{ Proof string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &identity) != nil || identity.Proof != proof(key, "server", nonce) {
		t.Fatal("valid client proof did not authenticate the listener")
	}
}

func TestHTTPAndCLIShareControllerLoop(t *testing.T) {
	c := controller{home: t.TempDir(), run: t.TempDir(), boot: "boot"}
	queue, done := make(chan operation), make(chan struct{})
	token := strings.Repeat("a", 64)
	server := localAPI(token, func(ctx context.Context, req request) (status, bool) {
		return submit(queue, done, operation{ctx, req, make(chan status, 1), nil})
	})
	go func() {
		controllerLoop(&c, queue, nil, func() {})
		close(done)
	}()
	cli := func(action string) (status, error) {
		client, daemon := net.Pipe()
		go serveCLI(daemon, queue, done)
		return sendCommand(client, request{Schema: schema, Action: action})
	}
	posted := make(chan int, 2)
	go func() { posted <- apiRequest(server.Handler, "POST", "/v1/start", token, "").Code }()
	go func() {
		posted <- apiRequest(server.Handler, "POST", "/v1/settings", token,
			`{"schema":1,"lan":{"port":15081},"low_latency":false}`).Code
	}()
	if s, err := cli("stop"); err != nil || !s.OK || s.Desired {
		t.Errorf("CLI Stop did not clear intent: %+v, %v", s, err)
	}
	for range 2 {
		if code := <-posted; code != 200 {
			t.Errorf("concurrent HTTP request failed: %d", code)
		}
	}
	r := apiRequest(server.Handler, "GET", "/v1/status", token, "")
	var s status
	if err := json.Unmarshal(r.Body.Bytes(), &s); err != nil || s.Schema != 1 || s.Settings.LAN.Port != 15081 || s.Desired {
		t.Errorf("HTTP snapshot does not reflect serialized CLI and HTTP operations: %+v, %v", s, err)
	}
	if stopped, err := cli("shutdown"); err != nil || !stopped.OK {
		t.Errorf("CLI shutdown failed: %+v, %v", stopped, err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("controller loop did not exit after shutdown")
	}
	var boot string
	if err := readPrivate(filepath.Join(c.run, "paused.json"), &boot); err != nil || boot != c.boot {
		t.Fatal("shutdown did not suppress autonomous recovery on this boot")
	}
}
