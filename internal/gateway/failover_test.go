package gateway

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestChainLifecycle(t *testing.T) {
	c := controller{home: t.TempDir(), run: t.TempDir(), boot: "test", version: "test"}
	c.xray = filepath.Join(c.home, "xray")
	if err := os.WriteFile(c.xray, []byte("#!/bin/sh\ncase \" $* \" in *' -test '*) exit 0;; esac\nexec /bin/sleep 300\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.resetChain()
		_ = c.child.stop(time.Second)
	})
	profile, err := importVLESS(dummyLink + "?security=tls")
	if err != nil {
		t.Fatal(err)
	}
	legacy := Profiles{Schema: schema, Active: "primary", Entries: map[string]Profile{"primary": profile}}
	if err := writePrivate(filepath.Join(c.home, "profiles.json"), legacy); err != nil {
		t.Fatal(err)
	}
	stubChainLAN(t, &c)
	token := strings.Repeat("a", 64)
	api := localAPI(token, func(_ context.Context, req request) (status, bool) {
		result, _ := c.execute(req)
		return result, true
	})
	post := func(path, body string, ok bool) status {
		t.Helper()
		response := apiRequest(api.Handler, "POST", "/v1/"+path, token, body)
		var s status
		if err := json.Unmarshal(response.Body.Bytes(), &s); err != nil || response.Code != 200 || s.OK != ok {
			t.Fatalf("%s: HTTP %d, status %+v, decode %v", path, response.Code, s, err)
		}
		return s
	}
	assertTraffic := func(s status, profile string) {
		t.Helper()
		if !s.GuardIPv4 || !s.GuardIPv6 || s.RunningProfile != profile || s.Capture != (profile != "") {
			t.Fatalf("unexpected traffic state for profile %q: %+v", profile, s)
		}
	}

	assertTraffic(post("start", "", true), "primary")
	if c.chain != nil || c.health != nil {
		t.Fatal("legacy single-profile selection enabled chain checks")
	}
	post("import", `{"name":"backup","link":"`+dummyLink+`?security=tls"}`, true)
	post("chains", `{"name":"home","profiles":["primary","primary"]}`, false)
	post("chains", `{"name":"home","profiles":["missing"]}`, false)
	post("chains", `{"name":"home","profiles":["primary","backup"]}`, true)
	s := post("select", `{"name":"home","chain":true}`, true)
	if !s.SelectionPending || s.ActiveChain != "home" || !slices.Equal(s.Chains["home"], []string{"primary", "backup"}) {
		t.Fatalf("chain selection or order was lost: %+v", s)
	}
	assertTraffic(s, "primary")
	s = post("restart", "", true)
	assertTraffic(s, "")
	if s.State != "waiting_vpn" || s.RunningChain != "home" || s.SelectionPending {
		t.Fatalf("chain did not begin behind the guards: %+v", s)
	}

	now := time.Now()
	probe := func(profile string, traffic, healthy bool) status {
		t.Helper()
		if !c.chain.priorityDue && now.Before(c.chain.nextAt) {
			now = c.chain.nextAt
		}
		index, active, ready := c.chain.nextProbe(now)
		if !ready || c.chain.names[index] != profile || active != traffic {
			t.Fatalf("unexpected probe: profile=%s active=%t ready=%t", c.chain.names[index], active, ready)
		}
		check := &healthCheck{index: index, active: active, traffic: c.child, cancel: func() {}}
		c.health = check
		c.finishHealthCheck(now, check, healthy)
		return c.report()
	}
	assertTraffic(probe("primary", false, true), "primary")
	for range failureLimit - 1 {
		assertTraffic(probe("primary", true, false), "primary")
	}
	assertTraffic(probe("primary", true, false), "")
	assertTraffic(probe("backup", false, true), "backup")
	assertTraffic(probe("backup", true, true), "backup")
	backup := c.child
	assertTraffic(probe("primary", false, true), "backup")
	if c.child != backup {
		t.Fatal("checking the primary replaced the working backup")
	}
	assertTraffic(probe("backup", true, true), "backup")
	assertTraffic(probe("primary", false, false), "backup")
	assertTraffic(probe("backup", true, true), "backup")
	assertTraffic(probe("primary", false, true), "backup")
	assertTraffic(probe("backup", true, true), "backup")
	assertTraffic(probe("primary", false, true), "primary")

	if err := c.crashXray(); err != nil {
		t.Fatal(err)
	}
	c.maintain(now, false, c.report())
	if c.retryAt.IsZero() {
		t.Fatal("watchdog did not schedule recovery after the traffic process exited")
	}
	c.maintain(c.retryAt, false, c.report())
	assertTraffic(c.report(), "primary")

	for range failureLimit {
		probe("primary", true, false)
	}
	s = probe("backup", false, false)
	assertTraffic(s, "")
	if s.State != "waiting_vpn" {
		t.Fatalf("exhausted chain did not wait for VPN: %+v", s)
	}
	assertTraffic(probe("primary", false, false), "")
	assertTraffic(probe("backup", false, true), "backup")
	assertTraffic(probe("backup", true, true), "backup")
	c.startHealthCheck(now)
	pending := c.health
	if pending == nil || c.probePID() == 0 {
		t.Fatal("expected a running candidate probe")
	}
	s = post("stop", "", true)
	assertTraffic(s, "")
	c.finishHealthCheck(now, pending, true)
	c.startHealthCheck(now.Add(time.Minute))
	if c.desired || c.chain != nil || c.pid() != 0 || c.probePID() != 0 || c.health != nil {
		t.Fatal("Stop allowed a delayed probe to restore the VPN")
	}
	var reasons []string
	for _, event := range s.FailoverEvents {
		reasons = append(reasons, event.Reason)
		if event.Time.IsZero() || event.Chain != "home" || (event.Profile == "" && event.Reason != "exhausted") {
			t.Fatalf("missing transition details: %+v", event)
		}
	}
	if want := []string{"started", "profile_failed", "failover", "failback", "profile_failed", "exhausted", "restored"}; !slices.Equal(reasons, want) {
		t.Fatalf("events %v, want %v", reasons, want)
	}
}

func stubChainLAN(t *testing.T, c *controller) {
	t.Helper()
	run, forwarding := runAndroidCommand, readForwarding
	t.Cleanup(func() { runAndroidCommand, readForwarding = run, forwarding })
	readForwarding = func(string) ([]byte, error) { return []byte("0"), nil }
	port := defaults().LAN.Port
	var firewallPlan [4]firewall
	var installed [4]bool
	var rule, route bool
	runAndroidCommand = func(input, tool string, args ...string) (string, error) {
		switch tool + " " + strings.Join(args, " ") {
		case "ip -4 route show table all":
			out := "default via 192.0.2.1 dev wlan0\n"
			if route {
				out += "local default dev lo table 27222 scope host\n"
			}
			return out, nil
		case "ip -4 rule show":
			if rule {
				return "8020: from all fwmark 0x20000000/0x20000000 iif wlan0 lookup 27222", nil
			}
		case "ip -o link show dev wlan0":
			return "3: wlan0: <UP,LOWER_UP>", nil
		case "ip -4 -o addr show":
			return "3: wlan0 inet 192.0.2.3/24", nil
		case "ss -lntu":
			if c.pid() != 0 {
				return "tcp LISTEN 0 0 127.0.0.1:15080\nudp UNCONN 0 0 127.0.0.1:15080", nil
			}
		}
		if tool == "ip" && len(args) >= 4 && args[0] == "-4" {
			switch {
			case args[1] == "route" && args[2] == "get":
				if len(args) == 4 {
					return args[3] + " dev wlan0", nil
				}
				return "local " + args[3] + " dev lo table 27222", nil
			case args[2] == "add" || args[2] == "del":
				if !installed[0] || !installed[1] {
					t.Fatal("policy routing changed without both FORWARD guards")
				}
				if args[1] == "rule" {
					rule = args[2] == "add"
				} else {
					route = args[2] == "add"
				}
			}
		}
		var out strings.Builder
		for i, f := range firewallPlan {
			if tool == f.tool+"-restore" {
				switch {
				case strings.Contains(input, "-X "+f.chain):
					if i < 2 {
						t.Fatal("a transition removed a FORWARD guard")
					}
					installed[i] = false
				case strings.Contains(input, "-N "+f.chain):
					if i == 3 && (!installed[0] || !installed[1] || !installed[2] || !rule || !route || c.pid() == 0) {
						t.Fatal("capture opened before guards, routing and Xray were ready")
					}
					installed[i] = true
				}
			}
			if installed[i] && tool == f.tool && slices.Equal(args, []string{"-w", "5", "-t", f.table, "-S"}) {
				out.WriteString("-N " + f.chain + "\n-A " + f.parent + " " + f.hook + "\n")
				for _, body := range f.body {
					out.WriteString("-A " + f.chain + " " + body + "\n")
				}
			}
		}
		return out.String(), nil
	}
	p, err := observe(LAN{Port: port})
	if err != nil {
		t.Fatal(err)
	}
	firewallPlan = p.firewall()
}
