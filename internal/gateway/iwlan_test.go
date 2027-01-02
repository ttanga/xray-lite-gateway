package gateway

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeIWLAN(t *testing.T, daemon bool, value string) (*string, *int) {
	t.Helper()
	run, path := runAndroidCommand, netmgrPath
	t.Cleanup(func() { runAndroidCommand, netmgrPath = run, path })
	netmgrPath = filepath.Join(t.TempDir(), "netmgrd")
	if daemon {
		if err := os.WriteFile(netmgrPath, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	property, calls := value, 0
	runAndroidCommand = func(_, tool string, args ...string) (string, error) {
		calls++
		switch {
		case tool == "getprop" && len(args) == 1 && args[0] == iwlanProperty:
			return property + "\n", nil
		case tool == "setprop" && len(args) == 2 && args[0] == iwlanProperty:
			property = args[1]
			return "", nil
		}
		return "", errors.New("unexpected command " + tool + " " + strings.Join(args, " "))
	}
	return &property, &calls
}

func TestIWLANRequiresRebootAfterChange(t *testing.T) {
	property, _ := fakeIWLAN(t, true, "true")
	c := controller{home: t.TempDir(), run: t.TempDir(), boot: "first"}
	expect := func(step, state string, reboot bool) {
		t.Helper()
		if gotState, gotReboot := c.iwlanStatus(); gotState != state || gotReboot != reboot {
			t.Fatalf("%s: got %q reboot=%t, want %q reboot=%t", step, gotState, gotReboot, state, reboot)
		}
	}
	expect("initial", "enabled", false)
	if err := c.configureIWLAN([]byte(`{"disabled":true}`)); err != nil || *property != "false" {
		t.Fatalf("IWLAN was not disabled: %q, %v", *property, err)
	}
	expect("disabled", "disabled", true)
	// The pending reboot survives a Controller restart on the same boot.
	c = controller{home: c.home, run: c.run, boot: c.boot}
	expect("controller restart", "disabled", true)
	if err := c.configureIWLAN([]byte(`{"disabled":false}`)); err != nil || *property != "true" {
		t.Fatalf("IWLAN was not restored: %q, %v", *property, err)
	}
	expect("reverted before reboot", "enabled", false)
	if err := c.configureIWLAN([]byte(`{"disabled":true}`)); err != nil {
		t.Fatal(err)
	}
	c.boot = "second"
	expect("after reboot", "disabled", false)
	for _, body := range []string{`{}`, `{"disabled":"yes"}`, `{"other":true}`} {
		if err := c.configureIWLAN([]byte(body)); err == nil || *property != "false" {
			t.Fatalf("invalid request %s was accepted", body)
		}
	}
}

func TestIWLANUnavailableOnOtherPhones(t *testing.T) {
	c := controller{home: t.TempDir(), run: t.TempDir(), boot: "boot"}
	for _, tc := range []struct {
		name   string
		daemon bool
		value  string
		calls  int
	}{{"no Qualcomm daemon", false, "true", 0}, {"no property", true, "", 2}} {
		property, calls := fakeIWLAN(t, tc.daemon, tc.value)
		if state, reboot := c.iwlanStatus(); state != "" || reboot {
			t.Fatalf("%s: setting is reported as available", tc.name)
		}
		if err := c.configureIWLAN([]byte(`{"disabled":true}`)); err == nil || *property != tc.value {
			t.Fatalf("%s: setting was changed", tc.name)
		}
		if *calls != tc.calls {
			t.Fatalf("%s: ran %d Android commands, want %d", tc.name, *calls, tc.calls)
		}
	}
}
