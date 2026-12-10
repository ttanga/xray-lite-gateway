package gateway

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWatchdogStopAndShutdown(t *testing.T) {
	c := controller{home: t.TempDir(), run: t.TempDir(), boot: "current"}
	if err := writePrivate(filepath.Join(c.home, "intent.json"), true); err != nil {
		t.Fatal(err)
	}
	var err error
	c.desired, err = desiredAt(c.home)
	if err != nil || !c.desired {
		t.Fatal("lost saved Start intent")
	}
	c.child, err = startChild(exec.Command("sh", "-c", "exit 17"))
	if err != nil {
		t.Fatal(err)
	}
	<-c.child.done
	now := time.Now()
	c.maintain(now, false, status{})
	if c.retryAt.IsZero() || c.failure == "" || c.backoff != 2*time.Second {
		t.Fatal("unexpected child exit did not schedule a bounded retry")
	}
	if s, _ := c.execute(request{Schema: schema, Action: "stop"}); !s.OK || s.Desired || s.Recovering {
		t.Fatalf("Stop did not cancel retry: %+v", s)
	}
	if c.maintain(now.Add(time.Minute), true, status{}) || c.child != nil {
		t.Fatal("Stop allowed automatic recovery")
	}
	if desired, err := desiredAt(c.home); err != nil || desired {
		t.Fatal("Stop intent was not persisted")
	}

	c.desired = true
	if err := writePrivate(filepath.Join(c.home, "intent.json"), true); err != nil {
		t.Fatal(err)
	}
	c.scheduleRetry(now, errors.New("waiting to restart"))
	s, shutdown := c.execute(request{Schema: schema, Action: "shutdown"})
	if !s.OK || !shutdown || !s.Desired || s.Recovering || c.maintain(now.Add(time.Minute), true, status{}) {
		t.Fatal("administrative shutdown did not suppress a pending recovery")
	}
	if paused, err := c.paused(); err != nil || !paused {
		t.Fatal("shutdown did not persist a boot-scoped pause")
	}
	c.boot = "after-reboot"
	if paused, err := c.paused(); err != nil || paused {
		t.Fatal("shutdown marker suppressed a future boot")
	}
}

func TestNetworkRecoveryPlanChanges(t *testing.T) {
	c := controller{}
	if _, err := c.reconcileObserved(plan{}, nil, errors.New("LAN not ready")); err == nil || !c.waitingNetwork {
		t.Fatal("lost LAN did not transition to waiting")
	}
	old := samplePlan()
	next := old
	next.Address = netip.MustParseAddr("192.0.2.4")
	next.Upstream = netip.MustParseAddr("192.0.2.2")
	next.Local = []netip.Addr{next.Address}
	if err := canMovePlan(old, next); err != nil {
		t.Fatal("address or gateway change on the same ingress was blocked")
	}
	for i := range 3 {
		if old.firewall()[i].hook != next.firewall()[i].hook {
			t.Fatal("network recovery would replace a live guard")
		}
	}
	if next.Source != old.Source || next.Destination != old.Destination {
		t.Fatal("network recovery changed explicit CIDRs")
	}
	next.Interface = "wlan1"
	if canMovePlan(old, next) == nil {
		t.Fatal("network recovery would move to another interface without explicit cleanup")
	}
}

func TestRecoveryPreservesGuardsAndRewritesOwnedCapturePlan(t *testing.T) {
	c := controller{home: t.TempDir(), run: t.TempDir(), boot: "test"}
	old := samplePlan()
	capture := old.firewall()[3]
	rules := "-N " + capture.chain + "\n-A " + capture.parent + " " + capture.hook + "\n"
	for _, body := range capture.body {
		rules += "-A " + capture.chain + " " + body + "\n"
	}
	original := runAndroidCommand
	t.Cleanup(func() { runAndroidCommand = original })
	runAndroidCommand = func(input, tool string, args ...string) (string, error) {
		switch {
		case tool == "iptables-restore":
			if !strings.Contains(input, "-X XLG2_CAPTURE") || strings.Contains(input, "XLG2_FORWARD") {
				t.Errorf("network loss changed resources outside capture")
			}
			rules = ""
		case tool == "iptables" && strings.Join(args, " ") == "-w 5 -t mangle -S":
			return rules, nil
		}
		// Other resources are absent or have no conflicts. They remain
		// untouched until the Controller reactivates capture.
		return "", nil
	}
	_, err := c.reconcileObserved(plan{}, &old, errors.New("Wi-Fi down"))
	if err == nil || !c.waitingNetwork || rules != "" {
		t.Fatal("lost Wi-Fi did not remove only the stale capture")
	}
	next := old
	next.Address = netip.MustParseAddr("192.0.2.4")
	next.Local = []netip.Addr{next.Address}
	if _, err := c.reconcileObserved(next, &old, nil); err != nil || c.waitingNetwork {
		t.Fatalf("returned Wi-Fi did not accept the changed address: %v", err)
	}
	saved, err := c.network()
	if err != nil || saved == nil || saved.Address != next.Address || saved.Source != old.Source ||
		saved.Destination != old.Destination || rules != "" {
		t.Fatal("LAN snapshot was not updated safely")
	}
}

func TestProfileAndMaintenanceDuringWatchdogBackoff(t *testing.T) {
	c := controller{home: t.TempDir(), run: t.TempDir(), boot: "test"}
	profile, err := importVLESS(dummyLink + "?security=tls")
	if err != nil {
		t.Fatal(err)
	}
	p := Profiles{Schema: schema, Active: "one", Entries: map[string]Profile{"one": profile, "two": profile}}
	if err := writePrivate(filepath.Join(c.home, "profiles.json"), p); err != nil {
		t.Fatal(err)
	}
	if err := c.setDesired(true); err != nil {
		t.Fatal(err)
	}
	c.scheduleRetry(time.Now(), errors.New("unexpected exit"))
	retry := c.retryAt
	selected, _ := c.execute(request{Schema: schema, Action: "select", Data: []byte(`{"name":"two"}`)})
	if !selected.OK || selected.ActiveProfile != "two" || c.retryAt != retry {
		t.Fatalf("profile selection changed the current retry: %+v", selected)
	}
	stopped, shutdown := c.execute(request{Schema: schema, Action: "_maintenance"})
	if !stopped.OK || !stopped.Desired || stopped.Recovering || !shutdown ||
		c.maintain(time.Now().Add(time.Minute), false, status{}) {
		t.Fatal("maintenance resumed the Watchdog or lost the saved intent")
	}
}

func TestWiFiHelpExit255(t *testing.T) {
	output, err := exec.Command("sh", "-c", "printf '%s\\n' '  force-low-latency-mode enabled|disabled'; exit 255").Output()
	if !wifiHelpSupportsLowLatency(string(output), err) || wifiHelpSupportsLowLatency("unknown command", err) {
		t.Fatal("help output did not distinguish capabilities on Android exit 255")
	}
}

func TestExecutableActivationRollback(t *testing.T) {
	stage, bin := t.TempDir(), t.TempDir()
	for _, file := range []struct{ dir, name, body string }{
		{bin, "xray", "original Xray"},
		{stage, "xray", "updated Xray"},
		{stage, "xray-lite", "updated Controller"},
	} {
		if err := os.WriteFile(filepath.Join(file.dir, file.name), []byte(file.body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(bin, "xray-lite"), 0700); err != nil {
		t.Fatal(err)
	}
	var failure updateError
	if err := activateExecutables(stage, bin, true); !errors.As(err, &failure) || failure.step != "update_controller" {
		t.Fatalf("unexpected update result: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(bin, "xray")); err != nil || string(data) != "original Xray" {
		t.Fatal("failed Controller activation did not restore Xray")
	}
}
