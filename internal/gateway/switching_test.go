package gateway

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLiveVPNSwitch(t *testing.T) {
	for _, tc := range []struct {
		name, selectJSON, want  string
		healthy                 []int
		badRoute, partial, stop bool
		stagedRestart           bool
		oldChain                bool
	}{
		{name: "profile", selectJSON: `{"name":"target","apply":true}`, want: "target", healthy: []int{0}},
		{name: "chain primary", selectJSON: `{"name":"chain","chain":true,"apply":true}`, want: "target", healthy: []int{0, 1}},
		{name: "chain to chain with pending checks", selectJSON: `{"name":"chain","chain":true,"apply":true}`,
			want: "target", healthy: []int{0, 1}, oldChain: true},
		{name: "periodic probes after staged restart", selectJSON: `{"name":"chain","chain":true}`, want: "target",
			healthy: []int{0, 1}, stagedRestart: true},
		{name: "chain fallback", selectJSON: `{"name":"chain","chain":true,"apply":true}`, want: "backup", healthy: []int{1}},
		{name: "unavailable", selectJSON: `{"name":"target","apply":true}`, want: "old"},
		{name: "route readback error", selectJSON: `{"name":"target","apply":true}`, want: "old", healthy: []int{0}, badRoute: true},
		{name: "partial preparation", selectJSON: `{"name":"chain","chain":true,"apply":true}`, want: "old", partial: true},
		{name: "stop", selectJSON: `{"name":"target","apply":true}`, stop: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := controller{home: t.TempDir(), run: t.TempDir(), boot: "test", version: "test"}
			c.xray = filepath.Join(c.home, "xray")
			if err := os.WriteFile(c.xray, []byte("#!/bin/sh\ncase \" $* \" in *' -test '*) exit 0;; esac\nexec /bin/sleep 300\n"), 0700); err != nil {
				t.Fatal(err)
			}
			stubChainLAN(t, &c)
			profile, err := importVLESS(dummyLink + "?security=tls")
			if err != nil {
				t.Fatal(err)
			}
			old := Profiles{Schema: schema, Active: "old", Entries: map[string]Profile{"old": profile, "target": profile, "backup": profile},
				Chains: map[string][]string{"chain": {"target", "backup"}}}
			initial := vpnHandlers{count: 1}
			if tc.oldChain {
				old.ActiveChain = "old-chain"
				old.Chains[old.ActiveChain] = []string{"old", "backup"}
				initial.count = 2
			}
			if err := c.saveProfiles(old); err != nil {
				t.Fatal(err)
			}

			rules := initial.rules(0)
			inbounds := map[string]bool{initial.probeTag(0): true}
			outbounds := map[string]bool{initial.outbound(0): true}
			if tc.oldChain {
				inbounds[initial.probeTag(1)] = true
				outbounds[initial.outbound(1)] = true
			}
			add := func(tags map[string]bool, key string, data []byte, partial bool) error {
				var input map[string][]struct{ Tag string }
				if err := json.Unmarshal(data, &input); err != nil {
					return err
				}
				for _, item := range input[key] {
					tags[item.Tag] = true
					if partial {
						return errors.New("partial add")
					}
				}
				return nil
			}
			list := func(key string, tags map[string]bool) ([]byte, error) {
				base := "lan"
				if key == "outbounds" {
					base = blockOutbound
				}
				items := []map[string]string{{"tag": base}}
				for tag := range tags {
					items = append(items, map[string]string{"tag": tag})
				}
				return json.Marshal(map[string]any{key: items})
			}
			runAPI, probe := runXrayAPI, probeSwitchHTTPS
			t.Cleanup(func() {
				c.cancelSwitch()
				_ = c.child.stop(time.Second)
				runXrayAPI, probeSwitchHTTPS = runAPI, probe
			})
			runXrayAPI = func(_ context.Context, _ string, data []byte, args ...string) ([]byte, error) {
				switch args[0] {
				case "ado":
					return nil, add(outbounds, "outbounds", data, false)
				case "adi":
					return nil, add(inbounds, "inbounds", data, tc.partial)
				case "adrules":
					var update struct{ Routing struct{ Rules []xrayRule } }
					if err := json.Unmarshal(data, &update); err != nil {
						return nil, err
					}
					if slices.Contains(args, "-append=true") {
						rules = append(rules, update.Routing.Rules...)
					} else {
						rules = update.Routing.Rules
					}
				case "lsrules":
					readback := []map[string]string{}
					for _, rule := range rules {
						tag := rule.OutboundTag
						if tc.badRoute && rule.RuleTag == "lan" && tag != initial.outbound(0) {
							tag = "unexpected"
						}
						readback = append(readback, map[string]string{"ruleTag": rule.RuleTag, "tag": tag})
					}
					return json.Marshal(map[string]any{"rules": readback})
				case "rmrules":
					rules = slices.DeleteFunc(rules, func(r xrayRule) bool { return slices.Contains(args[5:], r.RuleTag) })
				case "lsi":
					return list("inbounds", inbounds)
				case "lso":
					return list("outbounds", outbounds)
				case "rmi":
					for _, tag := range args[5:] {
						delete(inbounds, tag)
					}
				case "rmo":
					for _, tag := range args[5:] {
						delete(outbounds, tag)
					}
				}
				return nil, nil
			}
			release, probing := make(chan struct{}), make(chan struct{}, 2)
			probeSwitchHTTPS = func(ctx context.Context, socket, _ string, _ *x509.CertPool) string {
				probing <- struct{}{}
				select {
				case <-ctx.Done():
					return "cancelled"
				case <-release:
					for _, i := range tc.healthy {
						if socket == (vpnHandlers{bank: 1}).socket(c.run, i) {
							return "available"
						}
					}
					return "unavailable"
				}
			}

			start, _ := c.execute(request{Action: "start"})
			var oldCheck *healthCheck
			if tc.oldChain {
				now := time.Now()
				c.applyProbe(now, 0, false, true)
				if err := c.attemptStart(now); err != nil {
					t.Fatal(err)
				}
				start = c.report()
				checkCtx, cancel := context.WithCancel(context.Background())
				t.Cleanup(cancel)
				oldCheck = &healthCheck{index: 0, active: true, child: c.child, cancel: cancel}
				c.health = oldCheck
				c.auxHealth = map[int]*healthCheck{1: {index: 1, child: c.child, cancel: cancel}}
				t.Cleanup(func() {
					if checkCtx.Err() == nil {
						t.Error("old bank checks were not cancelled")
					}
				})
			}
			if !start.OK || start.State != "running" {
				t.Fatalf("start: %+v", start)
			}
			sw, _ := c.execute(request{Action: "select", Data: []byte(tc.selectJSON)})
			if tc.stagedRestart {
				if !sw.OK || !sw.SelectionPending || sw.Switching {
					t.Fatalf("staged selection: %+v", sw)
				}
				sw, _ = c.execute(request{Action: "restart"})
			}
			if !sw.OK || !sw.Switching || !sw.Capture || sw.RunningProfile != "old" || sw.PID != start.PID {
				t.Fatalf("during switch: %+v", sw)
			}
			pending := c.switching
			if tc.oldChain {
				now := time.Now().Add(healthInterval)
				c.startHealthCheck(now)
				if c.health != nil || len(c.auxHealth) != 0 || c.finishHealthCheck(now, oldCheck, false) {
					t.Fatal("old health check could change the active route during preparation")
				}
				manual, _ := c.execute(request{Action: "probe", Data: []byte(`{"name":"old"}`)})
				if manual.OK {
					t.Fatal("accepted another probe on the retiring bank")
				}
			}
			if !tc.partial {
				select {
				case <-probing:
				case <-time.After(time.Second):
					t.Fatal("target was not probed")
				}
			}
			stored, err := c.profiles()
			if err != nil || selectionOf(stored) != selectionOf(old) {
				t.Fatal("selection was persisted before health checks")
			}
			duplicate, _ := c.execute(request{Action: "select", Data: []byte(tc.selectJSON)})
			if duplicate.OK {
				t.Fatal("another selection was accepted during preparation")
			}
			if tc.stop {
				lock := filepath.Join(c.run, pending.handlers.probeTag(0)+".sock.lock")
				if err := os.WriteFile(lock, nil, 0600); err != nil {
					t.Fatal(err)
				}
				stopped, _ := c.execute(request{Action: "stop"})
				stored, err = c.profiles()
				_, lockErr := os.Stat(lock)
				if !stopped.OK || stopped.Desired || stopped.Switching || stopped.Capture || stopped.PID != 0 ||
					!stopped.GuardIPv4 || !stopped.GuardIPv6 || err != nil || stored.Active != "old" || !os.IsNotExist(lockErr) {
					t.Fatalf("stop did not cancel the switch and clean up: %+v; lock: %v", stopped, lockErr)
				}
				return
			}
			close(release)
			select {
			case prepared := <-pending.result:
				c.finishSwitch(pending, prepared)
			case <-time.After(time.Second):
				t.Fatal("preparation did not finish")
			}
			result := c.report()
			if result.Switching || result.SwitchCleanup || result.State != "running" || !result.Capture ||
				!result.GuardIPv4 || !result.GuardIPv6 || result.PID != start.PID || result.RunningProfile != tc.want {
				t.Fatalf("after switch: %+v", result)
			}
			if (result.SwitchError != "") != (tc.want == "old") {
				t.Fatalf("unexpected switch error: %q", result.SwitchError)
			}
			if tc.oldChain && (len(result.SwitchTiming.Candidates) != 2 ||
				result.SwitchTiming.Candidates[0].Profile != "target" || result.SwitchTiming.Candidates[0].Outcome != "available") {
				t.Fatalf("missing or out-of-order candidate diagnostics: %+v", result.SwitchTiming)
			}
			stored, err = c.profiles()
			if err != nil || selectionOf(stored).name != result.ActiveChain+result.ActiveProfile {
				t.Fatalf("durable selection differs from status: %v", err)
			}
			if tc.want == "old" && selectionOf(stored).name != "old" {
				t.Fatal("failed target was persisted for reboot")
			}
			lan := slices.IndexFunc(rules, func(r xrayRule) bool { return r.RuleTag == "lan" })
			if len(inbounds) != c.handlers.count || len(outbounds) != c.handlers.count ||
				len(rules) != c.handlers.count+1 || lan < 0 || !strings.HasPrefix(rules[lan].OutboundTag, c.handlers.prefix()) {
				t.Fatalf("routing or abandoned handlers remain: %v %v %v", rules, inbounds, outbounds)
			}
			if tc.stagedRestart {
				verifyPeriodicStandbyAfterSwitch(t, &c, result)
			}
		})
	}
}

func TestRetirementRequiresHandlerInventory(t *testing.T) {
	runAPI := runXrayAPI
	t.Cleanup(func() { runXrayAPI = runAPI })
	runXrayAPI = func(_ context.Context, _ string, _ []byte, _ ...string) ([]byte, error) {
		return []byte(`{}`), nil
	}
	if err := (xrayControl{}).removeVPN(vpnHandlers{count: 1}); err == nil {
		t.Fatal("retirement accepted an unrecognized handler inventory")
	}
}

func TestXrayAPIErrorUsesOnlySafeCategories(t *testing.T) {
	err := xrayAPIError("prepare failed", &exec.ExitError{Stderr: []byte("failed to build conf: credential marker")})
	if got := err.Error(); got != "prepare failed (config rejected)" {
		t.Fatalf("unexpected Xray error %q", got)
	}
}

func verifyPeriodicStandbyAfterSwitch(t *testing.T, c *controller, running status) {
	t.Helper()
	bank := vpnHandlers{bank: 1}
	primary, standby := bank.socket(c.run, 0), bank.socket(c.run, 1)
	sockets := make(chan string, 2)
	probe := probeChainHTTPS
	t.Cleanup(func() { probeChainHTTPS = probe })
	probeChainHTTPS = func(_ context.Context, socket, _ string, _ *x509.CertPool) bool {
		sockets <- socket
		return socket == standby
	}

	due := c.chain.nextAt
	if running.SwitchTiming == nil || running.SwitchTiming.CutoverAt == nil ||
		due.Sub(*running.SwitchTiming.CutoverAt) != healthInterval {
		t.Fatal("cutover did not schedule the first active probe at the regular interval")
	}
	early := due.Add(-time.Second)
	// Like the daemon tick: inspect the LAN before asking for a probe.
	c.maintain(early, true, running)
	c.startHealthCheck(early)
	if c.health != nil {
		t.Fatal("periodic health check started before its deadline")
	}
	c.startHealthCheck(due)
	check := c.health
	if check == nil || !check.active || check.index != 0 {
		t.Fatalf("periodic primary check did not start after cutover (guardPending=%t)", c.guardPending)
	}
	select {
	case healthy := <-check.result:
		if healthy || <-sockets != primary || !c.finishHealthCheck(time.Now(), check, healthy) {
			t.Fatal("primary check did not report a failure through the applied handler")
		}
	case <-time.After(time.Second):
		t.Fatal("periodic primary probe did not complete")
	}
	backup := c.auxHealth[1]
	if backup == nil {
		t.Fatal("first primary failure did not launch the standby check")
	}
	select {
	case socket := <-sockets:
		if socket != standby {
			t.Fatalf("standby used %q, want %q", socket, standby)
		}
	case <-time.After(time.Second):
		t.Fatal("standby probe did not run")
	}
	deadline := time.Now().Add(time.Second)
	for !c.collectAux() {
		if time.Now().After(deadline) {
			t.Fatal("standby probe did not complete")
		}
		time.Sleep(time.Millisecond)
	}
	result := c.report()
	if result.ActiveProbeFailures != 1 || result.ProfileProbeKinds["target"] != "active" ||
		result.ProfileProbeKinds["backup"] != "standby" || result.ProfileHealth["backup"] != "available" ||
		result.ProfileHealth["target"] != "unavailable" ||
		result.ProfileChecked["backup"].Before(result.ProfileChecked["target"]) ||
		result.State != "running" || result.PID != running.PID || result.RunningProfile != running.RunningProfile ||
		!result.GuardIPv4 || !result.GuardIPv6 || !result.Capture {
		t.Fatalf("unexpected status after first primary failure: %+v", result)
	}
}
