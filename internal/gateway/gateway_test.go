package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const dummyLink = "vless://00000000-0000-4000-8000-000000000001@vpn.example.test"

func TestVLESS(t *testing.T) {
	tls := dummyLink + ":8443?type=raw&security=tls&fp=chrome&alpn=h2%2Chttp%2F1.1#Ignored"
	reality := dummyLink + "?security=reality&flow=xtls-rprx-vision&pbk=" + strings.Repeat("A", 43) + "&sid=ab12&spx=%2F"
	for _, tc := range []struct {
		link, security string
		port           int
	}{{tls, "tls", 8443}, {reality, "reality", 443}} {
		p, err := importVLESS(tc.link)
		if err != nil || p.Security != tc.security || p.Port != tc.port || p.Fingerprint != "chrome" {
			t.Fatalf("valid %s import failed: %v", tc.security, err)
		}
		config := renderXray(p, 15080)
		var parsed struct {
			Outbounds []struct {
				Protocol       string
				StreamSettings map[string]json.RawMessage
			}
		}
		if err := json.Unmarshal(config, &parsed); err != nil || len(parsed.Outbounds) != 1 || parsed.Outbounds[0].Protocol != "vless" {
			t.Fatal("expected a single VPN outbound")
		}
		stream := parsed.Outbounds[0].StreamSettings
		if tc.security == "tls" && !bytes.Contains(stream["tlsSettings"], []byte(`"alpn":["h2","http/1.1"]`)) {
			t.Fatal("TLS ALPN missing or reordered")
		}
		if tc.security == "reality" && !bytes.Contains(stream["realitySettings"], []byte(`"shortId":"ab12"`)) {
			t.Fatal("REALITY short ID missing")
		}
		if xray := os.Getenv("XRAY_HOST"); xray != "" {
			if err := testXray(xray, config); err != nil {
				t.Fatalf("native Xray rejected the synthetic %s config: %v", tc.security, err)
			}
		}
	}
	for _, query := range []string{"security=tls&security=tls", "security=tls&type=ws",
		"security=tls&allowInsecure=1", "security=tls&fp=bogus", "security=reality&pbk=invalid",
		"security=tls&invalid%20credential=secret", "security=tls&alpn=h3"} {
		_, err := importVLESS(dummyLink + "?" + query)
		if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "00000000-") {
			t.Fatalf("invalid profile was accepted or leaked an input value")
		}
	}
}

func TestLocalSOCKSInboundRouting(t *testing.T) {
	profile, err := importVLESS(dummyLink + "?security=tls")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, wantOutbound string
		config             []byte
	}{
		{name: "single profile", wantOutbound: "vpn", config: renderXray(profile, 15080)},
		{name: "active chain", wantOutbound: "vpn-0-0", config: renderVPN([]Profile{profile}, 15080, t.TempDir(), 0)},
		{name: "waiting chain fails closed", wantOutbound: blockOutbound, config: renderVPN([]Profile{profile}, 15080, t.TempDir(), -1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var config struct {
				Inbounds []struct {
					Tag      string         `json:"tag"`
					Listen   string         `json:"listen"`
					Port     int            `json:"port"`
					Protocol string         `json:"protocol"`
					Settings map[string]any `json:"settings"`
				} `json:"inbounds"`
				Routing struct {
					Rules []xrayRule `json:"rules"`
				} `json:"routing"`
			}
			if err := json.Unmarshal(tc.config, &config); err != nil {
				t.Fatal(err)
			}
			var socks, lan bool
			for _, inbound := range config.Inbounds {
				switch inbound.Tag {
				case "local-socks":
					socks = inbound.Listen == "127.0.0.1" && inbound.Port == localSocksPort &&
						inbound.Protocol == "socks" && inbound.Settings["auth"] == "noauth" &&
						inbound.Settings["udp"] == false
				case "lan":
					lan = inbound.Protocol == "dokodemo-door"
				}
			}
			if !socks || !lan {
				t.Fatalf("missing or incorrect local SOCKS/LAN inbound: %+v", config.Inbounds)
			}
			found := false
			for _, rule := range config.Routing.Rules {
				if rule.RuleTag == "local-socks" && len(rule.InboundTag) == 1 &&
					rule.InboundTag[0] == "local-socks" && rule.OutboundTag == tc.wantOutbound {
					found = true
				}
			}
			if !found {
				t.Fatalf("SOCKS route did not target %q: %+v", tc.wantOutbound, config.Routing.Rules)
			}
		})
	}
}

func TestSettingsAndPrivateStorage(t *testing.T) {
	s := defaults()
	for _, bad := range []LAN{{Interface: "-j", Port: 15080}, {Source: "192.0.2.1/24", Port: 15080},
		{Destination: "::/0", Port: 15080}, {Port: 80}} {
		s.LAN = bad
		if s.validate() == nil {
			t.Fatal("invalid settings were accepted")
		}
	}
	s = defaults()
	c := controller{home: t.TempDir()}
	path := filepath.Join(c.home, "settings.json")
	if err := writePrivate(path, s); err != nil {
		t.Fatal(err)
	}
	if got, err := c.settings(); err != nil || got != s {
		t.Fatalf("private settings read failed: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.settings(); err == nil {
		t.Fatal("insecure settings permissions were accepted")
	}
}

func TestLANInterfaceIsAlwaysAutoDetected(t *testing.T) {
	c := controller{home: t.TempDir(), run: t.TempDir()}
	legacy := defaults()
	legacy.LAN.Interface = "wlan1"
	if err := writePrivate(filepath.Join(c.home, "settings.json"), legacy); err != nil {
		t.Fatal(err)
	}
	if settings, err := c.settings(); err != nil || settings.LAN.Interface != "" {
		t.Fatalf("legacy pinned interface was not normalized to Auto: %+v, %v", settings.LAN, err)
	}
	if err := c.configure([]byte(`{"schema":1,"lan":{"interface":"wlan0","port":15080}}`)); err != nil {
		t.Fatal(err)
	}
	var persisted Settings
	if err := readPrivate(filepath.Join(c.home, "settings.json"), &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.LAN.Interface != "" {
		t.Fatalf("configured interface was persisted instead of Auto: %q", persisted.LAN.Interface)
	}
}

func TestLowLatencyDefaultAndSavedChoice(t *testing.T) {
	c := controller{home: t.TempDir(), run: t.TempDir()}
	if settings, err := c.settings(); err != nil || !settings.LowLatency {
		t.Fatalf("new installation did not default to Low Latency: %+v, %v", settings, err)
	}
	if err := c.configure([]byte(`{"schema":1,"lan":{"port":15080},"low_latency":false}`)); err != nil {
		t.Fatal(err)
	}
	reopened := controller{home: c.home, run: c.run}
	if settings, err := reopened.settings(); err != nil || settings.LowLatency {
		t.Fatalf("reopened installation lost the explicit disabled setting: %+v, %v", settings, err)
	}
	if err := reopened.configure([]byte(`{"schema":1,"lan":{"port":15081}}`)); err != nil {
		t.Fatal(err)
	}
	if settings, err := reopened.settings(); err != nil || settings.LowLatency || settings.LAN.Port != 15081 {
		t.Fatalf("unrelated update did not keep Low Latency disabled: %+v, %v", settings, err)
	}
}

func samplePlan() plan {
	return plan{LAN: LAN{Interface: "wlan0", Source: "192.0.2.25/32", Destination: "198.51.100.20/32", Port: 15080},
		Address: netip.MustParseAddr("192.0.2.3"), Subnet: netip.MustParsePrefix("192.0.2.0/24"),
		Upstream: netip.MustParseAddr("192.0.2.1"), Local: []netip.Addr{netip.MustParseAddr("192.0.2.3")}}
}

func TestLANPlanAndKillSwitch(t *testing.T) {
	p := samplePlan()
	f := p.firewall()
	for i, tool := range []string{"iptables", "ip6tables"} {
		edits, err := f[i].edits("-A FORWARD -j ACCEPT", false, false)
		if err != nil || !slices.Equal(edits, []string{"-N XLG2_FORWARD", "-A XLG2_FORWARD -j DROP", "-I FORWARD 1 -i wlan0 -j XLG2_FORWARD"}) || f[i].tool != tool {
			t.Fatalf("missing unconditional %s LAN transit guard: %v, %v", tool, edits, err)
		}
		list := "-N XLG2_FORWARD\n-A FORWARD -i wlan0 -j XLG2_FORWARD\n-A FORWARD -j ACCEPT\n-A XLG2_FORWARD -j DROP\n"
		edits, err = f[i].edits(list, true, false)
		if err != nil || len(edits) != 0 {
			t.Fatalf("guard install is not idempotent: %v, %v", edits, err)
		}
		if _, err := f[i].edits(list, false, true); err == nil {
			t.Fatal("unowned guard accepted")
		}
		if _, err := f[i].edits(list+"-A INPUT -j XLG2_FORWARD\n", true, true); err == nil {
			t.Fatal("cleanup accepted a foreign reference")
		}
		if _, err := f[i].edits(list+"-A XLG2_FORWARD -j ACCEPT\n", true, false); err == nil {
			t.Fatal("repair accepted a foreign rule")
		}
		edits, err = f[i].edits(list, true, true)
		if err != nil || !slices.Equal(edits, []string{"-D FORWARD -i wlan0 -j XLG2_FORWARD", "-D XLG2_FORWARD -j DROP", "-X XLG2_FORWARD"}) {
			t.Fatalf("cleanup would alter unrelated rules: %v, %v", edits, err)
		}
	}
	rules := strings.Join(f[3].body, "\n")
	if f[3].parent != "PREROUTING" || f[3].hook != "-s 192.0.2.25/32 -d 198.51.100.20/32 -i wlan0 -j XLG2_CAPTURE" ||
		strings.Count(rules, " --tproxy-mark "+mark+"/"+mark) != 2 ||
		!strings.Contains(rules, "-d 192.0.2.3/32 -j RETURN") || !strings.Contains(rules, "-p udp -m udp --sport 68 --dport 67 -j RETURN") {
		t.Fatal("TPROXY plan lacks scope or exclusions")
	}
	if strings.Index(rules, "-d 192.0.2.3/32") > strings.Index(rules, "TPROXY") || f[2].parent != "INPUT" {
		t.Fatal("local exclusions and listener guard are required before capture")
	}
}

func TestLANDiscoveryAndPolicyOwnership(t *testing.T) {
	p := samplePlan()
	routes := "default via 100.64.0.1 dev rmnet_data0 table 1008\n default via 192.0.2.1 dev wlan0 table 1016\n"
	if iface, via, err := findUpstream(routes, ""); err != nil || iface != p.Interface || via != p.Upstream {
		t.Fatalf("Wi-Fi LAN discovery failed: %v", err)
	}
	if _, _, err := findUpstream(routes+"default via 192.0.2.2 dev wlan0\n", ""); err == nil {
		t.Fatal("ambiguous gateway was accepted")
	}
	rules := "8020:\tfrom all fwmark " + mark + "/" + mark + " iif wlan0 lookup " + tableID + "\n"
	owned := " local   default  dev lo table " + tableID + " scope host  \n"
	rule, route, err := p.routeState(rules, owned, true)
	if err != nil || !rule || !route {
		t.Fatalf("owned route with ip spacing was not recognized: %v", err)
	}
	if _, _, err := p.routeState(rules, owned, false); err == nil {
		t.Fatal("unowned route accepted")
	}
	if _, _, err := p.routeState("8000: from all fwmark 0x0/0x30000000 lookup 90", "", true); err == nil {
		t.Fatal("overlapping policy mark accepted")
	}
}

func TestOwnedProcessLifecycle(t *testing.T) {
	foreign := exec.Command("/bin/sleep", "30")
	if err := foreign.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = foreign.Process.Kill()
		_ = foreign.Wait()
	}()
	for range 5 {
		c, err := startChild(exec.Command("/bin/sleep", "30"))
		if err != nil {
			t.Fatal(err)
		}
		if !c.running() {
			t.Fatal("sleep child stopped prematurely")
		}
		for range 2 {
			if err := c.stop(time.Second); err != nil || c.running() {
				t.Fatalf("could not stop child idempotently: %v", err)
			}
		}
	}
	if err := foreign.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("unmanaged process was affected: %v", err)
	}
}

func TestChildAlreadyExitedAndForcedStop(t *testing.T) {
	c, err := startChild(exec.Command("/bin/sh", "-c", "exit 7"))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.done:
	case <-time.After(time.Second):
		t.Fatal("wait did not report spontaneous exit")
	}
	if c.result == nil || c.stop(time.Millisecond) != nil || c.running() {
		t.Fatal("stopping an exited program did not succeed")
	}

	cmd := exec.Command("/bin/sh", "-c", "trap '' TERM; printf ready; while :; do :; done")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	c, err = startChild(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer c.stop(0)
	if _, err := io.ReadFull(out, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	if err := c.stop(20 * time.Millisecond); err != nil || c.running() {
		t.Fatalf("TERM-resistant child did not stop: %v", err)
	}
}

func TestStatusJSON(t *testing.T) {
	c := controller{home: t.TempDir(), run: t.TempDir(), boot: "test"}
	s := c.report()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := decode(raw, &s); err != nil || s.State != "stopped" || s.Schema != 1 ||
		s.GatewayVersion != Version || !bytes.Contains(raw, []byte(`"profiles":[]`)) || s.GuardIPv4 || s.PID != 0 {
		t.Fatalf("incompatible stopped status: %s", raw)
	}
	var version bytes.Buffer
	if rc := CLI([]string{"version", "--json"}, strings.NewReader(""), &version, &version); rc != 0 {
		t.Fatalf("version exit: %d", rc)
	}
	if err := json.Unmarshal(version.Bytes(), &s); err != nil || s.GatewayVersion != Version {
		t.Fatalf("version JSON: %q", version.Bytes())
	}
}
