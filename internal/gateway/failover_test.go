package gateway

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestChainLifecycle(t *testing.T) {
	probeHTTPS := probeChainHTTPS
	t.Cleanup(func() { probeChainHTTPS = probeHTTPS })
	probeChainHTTPS = func(ctx context.Context, _, _ string, _ *x509.CertPool) bool {
		<-ctx.Done()
		return false
	}
	c := controller{home: t.TempDir(), run: t.TempDir(), boot: "test", version: "test"}
	c.xray = filepath.Join(c.home, "xray")
	if err := os.WriteFile(c.xray, []byte("#!/bin/sh\ncase \" $* \" in *' -test '*) exit 0;; esac\nexec /bin/sleep 300\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.resetChain()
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
	mismatchRoute := stubChainRouting(t, &c)
	const testBlock = "-A XLG2_HIL_VPN -d 192.0.2.50/32 -p tcp -m tcp --dport 443 -j DROP"
	const testFault = "-N " + hilVPNChain + "\n" + hilVPNHook + "\n" + testBlock + "\n"
	hilRules := testFault
	cleanupReadback := false
	keepHILRules := false
	run := runAndroidCommand
	runAndroidCommand = func(input, tool string, args ...string) (string, error) {
		out, err := run(input, tool, args...)
		if tool == "iptables-restore" && strings.Contains(input, "-X "+hilVPNChain) {
			want := "*filter\n-D OUTPUT -j " + hilVPNChain + "\n-D" + testBlock[2:] + "\n-X " + hilVPNChain + "\nCOMMIT\n"
			if input != want {
				t.Fatalf("unexpected HIL cleanup: %s", input)
			}
			cleanupReadback = false
			if !keepHILRules {
				hilRules = ""
			}
		}
		if tool == "iptables" && slices.Equal(args, []string{"-w", "5", "-t", "filter", "-S"}) {
			cleanupReadback = true
			out += hilRules + "-A OUTPUT -j ACCEPT\n"
		}
		return out, err
	}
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
	if hilRules != "" || !cleanupReadback {
		t.Fatal("Start did not remove and read back the HIL firewall rules")
	}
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
	hilRules = testFault
	keepHILRules = true
	s = post("restart", "", false)
	if s.Capture || !s.GuardIPv4 || !s.GuardIPv6 || !strings.Contains(s.Message, "HIL rules remain") {
		t.Fatalf("unconfirmed HIL cleanup did not fail closed: %+v", s)
	}
	c.maintain(time.Now().Add(time.Minute), true, s)
	if c.pid() != 0 || c.report().Capture || hilRules == "" {
		t.Fatal("ordinary recovery reopened capture or removed the fault after cleanup failed")
	}
	keepHILRules = false
	s = post("restart", "", true)
	assertTraffic(s, "")
	if hilRules != "" || !cleanupReadback {
		t.Fatal("Restart did not remove and read back the HIL firewall rules")
	}
	if s.State != "waiting_vpn" || s.RunningChain != "home" || s.SelectionPending || s.PID == 0 {
		t.Fatalf("chain did not begin behind the guards: %+v", s)
	}
	chainChild := c.child
	assertChild := func() {
		t.Helper()
		if c.child != chainChild || c.pid() == 0 {
			t.Fatal("a route transition replaced or stopped Xray")
		}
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
		if active && c.chain.failures > 0 {
			c.prepareStandby(index)
		}
		check := &healthCheck{index: index, active: active, child: c.child, cancel: func() {}}
		c.health = check
		c.finishHealthCheck(now, check, healthy)
		return c.report()
	}
	assertTraffic(probe("primary", false, true), "primary")
	hilRules = testFault
	var preparedAt time.Time
	for range failureLimit - 1 {
		s = probe("primary", true, false)
		assertTraffic(s, "primary")
		check := c.auxHealth[1]
		if check == nil || check.manual {
			t.Fatal("active failure did not launch a standby probe")
		}
		check.cancel()
		result := make(chan bool, 1)
		result <- true
		preparedAt = now.Add(time.Second)
		c.auxHealth[1] = &healthCheck{index: 1, child: c.child, cancel: func() {}, result: result, finishedAt: preparedAt}
		if c.chain.failures == failureLimit-1 {
			// The next active result can be dispatched before the monitor
			// tick that normally collects the completed standby result.
			break
		}
		if !c.collectAux() {
			t.Fatal("standby result was not collected")
		}
		s = c.report()
		if s.ActiveProbeFailures == 0 || s.ProfileProbeKinds["primary"] != "active" ||
			s.ProfileProbeKinds["backup"] != "standby" || !s.ProfileChecked["backup"].Equal(preparedAt) {
			t.Fatalf("missing standby diagnostics: %+v", s)
		}
	}
	s = probe("primary", true, false)
	assertTraffic(s, "backup")
	last := s.FailoverEvents[len(s.FailoverEvents)-1]
	failed := s.FailoverEvents[len(s.FailoverEvents)-2]
	if failed.Reason != "profile_failed" || failed.Profile != "primary" ||
		last.Reason != "failover" || last.PreparedAt == nil || !last.PreparedAt.Equal(preparedAt) || hilRules == "" {
		t.Fatalf("failover did not use the standby result or removed the HIL fault: %+v", last)
	}
	assertTraffic(probe("backup", true, true), "backup")
	assertTraffic(probe("primary", false, true), "backup")
	assertChild()
	assertTraffic(probe("backup", true, true), "backup")
	assertTraffic(probe("primary", false, false), "backup")
	assertTraffic(probe("backup", true, true), "backup")
	assertTraffic(probe("primary", false, true), "backup")
	assertTraffic(probe("backup", true, true), "backup")
	*mismatchRoute = true
	s = probe("primary", false, true)
	assertTraffic(s, "")
	if s.State != "recovering" || c.retryAt.IsZero() || c.chain.applied != unknownRoute {
		t.Fatalf("unconfirmed route did not fail closed: %+v", s)
	}
	assertChild()
	*mismatchRoute = false
	c.maintain(c.retryAt, false, s)
	assertTraffic(c.report(), "primary")
	assertChild()

	if err := c.crashXray(); err != nil {
		t.Fatal(err)
	}
	c.maintain(now, false, c.report())
	if c.retryAt.IsZero() {
		t.Fatal("watchdog did not schedule recovery after the traffic process exited")
	}
	c.maintain(c.retryAt, false, c.report())
	s = c.report()
	assertTraffic(s, "")
	if c.child == chainChild || s.PID == 0 || s.State != "waiting_vpn" {
		t.Fatalf("watchdog recovery must check the new process before reopening capture: %+v", s)
	}
	chainChild = c.child
	assertTraffic(probe("primary", false, true), "primary")

	for range failureLimit {
		probe("primary", true, false)
	}
	s = c.report()
	assertTraffic(s, "")
	if s.State != "waiting_vpn" || !c.chain.waitingStandby || c.chain.applied != -1 {
		t.Fatalf("waiting for standby must block LAN behind both guards: %+v", s)
	}
	backup := c.auxHealth[1]
	c.startHealthCheck(now)
	if backup == nil || c.auxHealth[1] != backup || c.health != nil {
		t.Fatal("controller replaced the standby probe still in progress")
	}
	backup.cancel()
	unavailable := make(chan bool, 1)
	unavailable <- false
	c.auxHealth[1] = &healthCheck{child: c.child, cancel: func() {}, result: unavailable, finishedAt: now.Add(time.Second)}
	c.collectAux()
	now = now.Add(time.Second)
	c.resolveStandby(now, true)
	s = probe("backup", false, false)
	assertTraffic(s, "")
	assertChild()
	if s.State != "waiting_vpn" {
		t.Fatalf("exhausted chain did not wait for VPN: %+v", s)
	}
	assertTraffic(probe("primary", false, false), "")
	assertTraffic(probe("backup", false, true), "backup")
	assertChild()
	assertTraffic(probe("backup", true, true), "backup")
	c.startHealthCheck(now)
	pending := c.health
	if pending == nil || pending.child != chainChild {
		t.Fatal("expected a candidate probe through the traffic process")
	}
	s = post("stop", "", true)
	assertTraffic(s, "")
	c.finishHealthCheck(now, pending, true)
	c.startHealthCheck(now.Add(time.Minute))
	if c.desired || c.chain != nil || c.pid() != 0 || c.health != nil {
		t.Fatal("Stop allowed a delayed probe to restore the VPN")
	}
	var reasons []string
	for _, event := range s.FailoverEvents {
		reasons = append(reasons, event.Reason)
		if event.Time.IsZero() || event.Chain != "home" || (event.Profile == "" && event.Reason != "exhausted") {
			t.Fatalf("missing transition details: %+v", event)
		}
	}
	if want := []string{"started", "profile_failed", "failover", "failback", "started", "profile_failed", "exhausted", "restored"}; !slices.Equal(reasons, want) {
		t.Fatalf("events %v, want %v", reasons, want)
	}
}

func TestThresholdDoesNotReuseExpiredOrUnsuccessfulStandby(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name    string
		age     time.Duration
		healthy bool
	}{
		{name: "completed more than one interval ago", age: healthInterval + time.Millisecond, healthy: true},
		{name: "refresh reported failure", age: time.Second},
		{name: "completed after threshold", age: -time.Millisecond, healthy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := controller{child: &child{done: make(chan struct{})}}
			c.chain = newChainRun(Profiles{ActiveChain: "home", Chains: map[string][]string{"home": {"primary", "backup"}}})
			c.chain.activate(now.Add(-time.Minute), 0, "")
			c.chain.failures = failureLimit - 1
			c.chain.prepared[1] = now.Add(-time.Second)
			result := make(chan bool, 1)
			result <- tc.healthy
			c.auxHealth = map[int]*healthCheck{1: {
				child: c.child, cancel: func() {}, result: result, finishedAt: now.Add(-tc.age),
			}}
			if !c.applyProbe(now, 0, true, false) || c.chain.active != -1 ||
				c.chain.transitionPreparedAt != nil || len(c.auxHealth) != 0 ||
				len(c.failoverEvents) != 1 || c.failoverEvents[0].Reason != "profile_failed" {
				t.Fatalf("invalid standby result bypassed candidate search: %+v", c.chain)
			}
		})
	}
}

func TestStandbyRefreshRunsWithActiveChecks(t *testing.T) {
	c := controller{desired: true, child: &child{process: &os.Process{Pid: 42}, done: make(chan struct{})}}
	c.chain = newChainRun(Profiles{ActiveChain: "home", Chains: map[string][]string{"home": {"primary", "backup"}}})
	now := time.Now()
	c.chain.activate(now, 0, "")
	probe := probeChainHTTPS
	t.Cleanup(func() {
		c.cancelHealthCheck()
		probeChainHTTPS = probe
	})
	probeChainHTTPS = func(ctx context.Context, _, _ string, _ *x509.CertPool) bool {
		<-ctx.Done()
		return false
	}
	finishActive := func(healthy bool) {
		check := c.health
		check.cancel()
		<-check.result
		c.finishHealthCheck(now, check, healthy)
	}

	now = c.chain.nextAt
	c.startHealthCheck(now)
	if c.health == nil || c.auxHealth[1] != nil {
		t.Fatal("the first active probe must run alone")
	}
	finishActive(false)
	first := c.auxHealth[1]
	if first == nil {
		t.Fatal("the first failure did not start standby")
	}
	first.cancel()
	<-first.result
	first.result <- true
	c.collectAux()

	now = c.chain.nextAt
	c.startHealthCheck(now)
	refresh := c.auxHealth[1]
	if c.health == nil || refresh == nil || refresh == first {
		t.Fatal("the second active probe did not start a fresh standby probe")
	}
	finishActive(false)
	c.prepareStandby(0)
	if c.auxHealth[1] != refresh {
		t.Fatal("an active failure duplicated standby already in progress")
	}
	refresh.cancel()
	<-refresh.result
	refresh.result <- true
	c.collectAux()
	now = c.chain.nextAt
	c.startHealthCheck(now)
	third := c.auxHealth[1]
	if c.health == nil || third == nil || third == refresh || c.chain.prepared[1].IsZero() {
		t.Fatal("the third active probe did not start a fresh standby probe")
	}
	finishActive(true)
	if c.chain.failures != 0 || len(c.auxHealth) != 0 || !c.chain.prepared[1].IsZero() {
		t.Fatal("primary recovery did not clear standby preparation")
	}
	select {
	case <-third.result:
	case <-time.After(time.Second):
		t.Fatal("primary recovery did not cancel the standby worker")
	}
}

func TestStandbyAndActiveCompletionOrder(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		activeTime, standbyTime time.Duration
		healthy                 bool
		want                    int
	}{
		{"instant standby before active timeout", healthTimeout, time.Millisecond, true, 1},
		{"instant active failure before standby", time.Millisecond, time.Second, true, 1},
		{"both reach deadline standby result ready", healthTimeout, healthTimeout, true, 1},
		{"active fails before standby times out", time.Millisecond, healthTimeout, false, -1},
		{"standby times out before active result", healthTimeout, healthTimeout - time.Millisecond, false, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			c := controller{child: &child{done: make(chan struct{})}}
			c.chain = newChainRun(Profiles{ActiveChain: "home", Chains: map[string][]string{"home": {"primary", "backup"}}})
			c.chain.activate(start.Add(-time.Minute), 0, "")
			c.chain.failures = failureLimit - 1
			// An earlier success is already stale by the third active probe.
			c.chain.prepared[1] = start.Add(-healthInterval)
			result := make(chan bool, 1)
			standby := start.Add(tc.standbyTime)
			c.auxHealth = map[int]*healthCheck{1: {
				child: c.child, cancel: func() {}, result: result, finishedAt: standby,
			}}
			if tc.standbyTime <= tc.activeTime {
				result <- tc.healthy
			}
			c.applyProbe(start.Add(tc.activeTime), 0, true, false)
			if tc.standbyTime > tc.activeTime {
				if c.chain.active != -1 || !c.chain.waitingStandby || len(c.auxHealth) != 1 {
					t.Fatal("the threshold did not preserve standby while blocking LAN")
				}
				result <- tc.healthy
				c.collectAux()
				c.resolveStandby(standby, true)
			}
			if c.chain.active != tc.want || c.chain.waitingStandby {
				t.Fatalf("active=%d, waiting=%t, want active=%d", c.chain.active, c.chain.waitingStandby, tc.want)
			}
			if tc.want >= 0 && (c.chain.transitionPreparedAt == nil || !c.chain.transitionPreparedAt.Equal(standby)) {
				t.Fatal("failover did not use the completed standby probe")
			}
		})
	}
}

func TestWaitingStandbyKeepsProfilePriority(t *testing.T) {
	now := time.Now()
	c := controller{child: &child{done: make(chan struct{})}}
	c.chain = newChainRun(Profiles{ActiveChain: "home", Chains: map[string][]string{"home": {"primary", "first", "second"}}})
	c.chain.activate(now.Add(-time.Minute), 0, "")
	c.chain.failures = failureLimit - 1
	c.auxHealth = make(map[int]*healthCheck)
	for _, index := range []int{1, 2} {
		c.auxHealth[index] = &healthCheck{child: c.child, cancel: func() {}, result: make(chan bool, 1)}
	}
	c.applyProbe(now, 0, true, false)
	second := c.auxHealth[2]
	second.finishedAt = now.Add(time.Second)
	second.result <- true
	c.collectAux()
	c.resolveStandby(second.finishedAt, true)
	if !c.chain.waitingStandby || c.chain.active != -1 {
		t.Fatal("the lower-priority reserve bypassed the standby still in progress")
	}
	first := c.auxHealth[1]
	first.finishedAt = now.Add(healthTimeout)
	first.result <- true
	c.collectAux()
	c.resolveStandby(first.finishedAt, true)
	if c.chain.active != 1 || c.chain.waitingStandby {
		t.Fatal("the highest-priority available reserve was not selected")
	}
}

func stubChainRouting(t *testing.T, c *controller) *bool {
	t.Helper()
	run := runXrayAPI
	t.Cleanup(func() { runXrayAPI = run })
	mismatch := false
	var rules []xrayRule
	runXrayAPI = func(_ context.Context, _ string, data []byte, args ...string) ([]byte, error) {
		if s := c.report(); !s.GuardIPv4 || !s.GuardIPv6 || s.Capture {
			t.Fatalf("route update must run behind both guards with capture off: %+v", s)
		}
		switch args[0] {
		case "adrules":
			var update struct {
				Routing struct {
					Rules []xrayRule `json:"rules"`
				} `json:"routing"`
			}
			err := json.Unmarshal(data, &update)
			rules = update.Routing.Rules
			return nil, err
		case "lsrules":
			var readback []map[string]string
			for _, rule := range rules {
				readback = append(readback, map[string]string{"ruleTag": rule.RuleTag, "tag": rule.OutboundTag})
			}
			if mismatch {
				readback[len(readback)-1]["tag"] = "unexpected"
			}
			return json.Marshal(map[string]any{"rules": readback})
		default:
			return nil, errors.New("unexpected Xray API command")
		}
	}
	return &mismatch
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
