package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func integrationXray(t *testing.T) string {
	t.Helper()
	if os.Getenv("XRAY_INTEGRATION") == "" {
		t.Skip("set XRAY_INTEGRATION=1 to run the loopback Xray tests")
	}
	binary, err := exec.LookPath("xray")
	if err != nil {
		t.Fatal(err)
	}
	return binary
}

func TestRealXrayVPNConfig(t *testing.T) {
	binary := integrationXray(t)
	profile, err := importVLESS(dummyLink + "?security=tls")
	if err != nil {
		t.Fatal(err)
	}
	if err := testXray(binary, renderVPN([]Profile{profile, profile}, 15080, "/tmp/xlg-test", 0)); err != nil {
		t.Fatal(err)
	}
}

type xrayHealthGate struct{ entered, release chan struct{} }

func TestRealXrayRepeatedChainSwitch(t *testing.T) {
	binary := integrationXray(t)
	run, err := os.MkdirTemp("", "xlg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(run) })
	x := xrayControl{binary, run}
	var gates [2]atomic.Pointer[xrayHealthGate]
	var profiles []Profile
	var inbounds, outbounds []xrayObject
	var rules []xrayRule
	roots := x509.NewCertPool()
	for i, name := range []string{"primary", "backup"} {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/health" {
				_, _ = io.WriteString(w, name)
				return
			}
			if gate := gates[i].Load(); gate != nil {
				close(gate.entered)
				select {
				case <-gate.release:
				case <-r.Context().Done():
					return
				}
			}
			w.WriteHeader(http.StatusNoContent)
		})}}
		origin.StartTLS()
		t.Cleanup(origin.Close)
		roots.AddCert(origin.Certificate())
		addr := origin.Listener.Addr().String()
		udp, err := net.ListenPacket("udp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = udp.Close() })
		go func() {
			var data [64]byte
			for {
				if _, peer, err := udp.ReadFrom(data[:]); err == nil {
					_, _ = udp.WriteTo([]byte(name), peer)
				} else {
					return
				}
			}
		}()
		port := freeXrayPort(t)
		// Plain VLESS stays on loopback. The probe still uses real HTTPS
		// through the private Xray HTTP inbound and its candidate VLESS handler.
		profile := Profile{ID: "38a3c87a-ce71-432c-9b2e-09324d948a26", Server: "127.0.0.1", Port: port, Security: "none"}
		profiles = append(profiles, profile)
		inbounds = append(inbounds, xrayObject{"tag": name, "listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings": xrayObject{"clients": []xrayObject{{"id": profile.ID}}, "decryption": "none"}})
		outbounds = append(outbounds, xrayObject{"tag": name, "protocol": "freedom", "settings": xrayObject{"redirect": addr}})
		rules = append(rules, xrayRule{"field", []string{name}, name, name})
	}
	server := xrayConfig(inbounds, outbounds)
	server["routing"] = xrayObject{"rules": rules}
	startIntegrationXray(t, binary, server)
	for _, profile := range profiles {
		waitXrayListener(t, "tcp", net.JoinHostPort(profile.Server, strconv.Itoa(profile.Port)))
	}
	lanPort := freeXrayPort(t)
	lanAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(lanPort))
	var client xrayObject
	if err := json.Unmarshal(renderVPN(profiles, lanPort, run, 0), &client); err != nil {
		t.Fatal(err)
	}
	lan := client["inbounds"].([]any)[0].(map[string]any)
	// A fixed destination substitutes for Android's transparent capture.
	lan["settings"] = xrayObject{"network": "tcp,udp", "address": "127.0.0.1", "port": 8443}
	delete(lan, "streamSettings")
	child := startIntegrationXray(t, binary, client)
	waitXrayListener(t, "unix", x.run+"/"+routeSocket)
	clientHTTP := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true,
	}}
	t.Cleanup(clientHTTP.CloseIdleConnections)
	probe := probeSwitchHTTPS
	t.Cleanup(func() { probeSwitchHTTPS = probe })
	probeSwitchHTTPS = func(ctx context.Context, socket, _ string, _ *x509.CertPool) string {
		return checkHTTPS(ctx, socket, "https://127.0.0.1:8443/health", roots)
	}

	assertTraffic := func(expected string) {
		t.Helper()
		response, err := clientHTTP.Get("https://" + lanAddr + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK || string(body) != expected {
			t.Fatalf("TCP got %q (%v), want %s", body, err, expected)
		}
		conn, err := net.DialTimeout("udp4", lanAddr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err = conn.Write([]byte("probe")); err != nil {
			t.Fatal(err)
		}
		var data [32]byte
		n, err := conn.Read(data[:])
		if err != nil || string(data[:n]) != expected {
			t.Fatalf("UDP got %q (%v), want %s", data[:n], err, expected)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	var preparing sync.WaitGroup
	defer func() {
		cancel()
		preparing.Wait()
	}()
	active := vpnHandlers{count: 2}
	old, next := "primary", "backup"
	assertTraffic(old)
	for i := range 6 {
		target := vpnHandlers{bank: 1 - active.bank, count: 2}
		preferred := (i + 1) % 2
		gate := &xrayHealthGate{make(chan struct{}), make(chan struct{})}
		gates[preferred].Store(gate)
		results := make(chan switchPreparation, 1)
		preparing.Go(func() {
			results <- x.prepareVPN(ctx, target, []Profile{profiles[preferred], profiles[1-preferred]})
		})
		func() {
			defer func() {
				gates[preferred].Store(nil)
				close(gate.release)
			}()
			select {
			case <-gate.entered:
			case result := <-results:
				t.Fatalf("preparation completed without the preferred HTTPS check: %+v", result)
			case <-time.After(4 * time.Second):
				t.Fatal("preferred HTTPS check did not reach the local server")
			}
			for range 4 {
				assertTraffic(old)
			}
		}()
		select {
		case result := <-results:
			if result.err != nil || result.index != 0 || len(result.probes) != 2 {
				t.Fatalf("switch %d did not select the first healthy member: %+v", i, result)
			}
		case <-time.After(healthTimeout):
			t.Fatal("switch did not finish after releasing the preferred check")
		}
		if err := x.applyRoute(target.rules(0)); err != nil {
			t.Fatal(err)
		}
		assertTraffic(next)
		if err := x.removeVPN(active); err != nil {
			t.Fatal(err)
		}
		assertTraffic(next)
		if !child.running() {
			t.Fatal("gateway Xray exited during live switching")
		}
		active, old, next = target, next, old
	}
}

func startIntegrationXray(t *testing.T, binary string, config xrayObject) *child {
	t.Helper()
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	cmd := xrayCommand(context.Background(), binary, data, "run", "-config", "stdin:")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr // only loopback fixture settings
	process, err := startChild(cmd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = process.stop(time.Second) })
	return process
}

func freeXrayPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func waitXrayListener(t *testing.T, network, addr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var dialer net.Dialer
	for {
		conn, err := dialer.DialContext(ctx, network, addr)
		if err == nil {
			_ = conn.Close()
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(fmt.Errorf("waiting for Xray %s: %w", network, err))
		case <-time.After(20 * time.Millisecond):
		}
	}
}
