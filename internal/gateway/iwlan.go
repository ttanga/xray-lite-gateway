package gateway

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const iwlanProperty = "persist.vendor.data.iwlan.enable"

// Qualcomm netmgrd enables IPv4 forwarding for carrier Wi-Fi calling (IWLAN).
// Phones with other modems, such as Tensor Pixels, do not ship this daemon.
var netmgrPath = "/vendor/bin/netmgrd"

// iwlanBoot keeps the value netmgrd started with, because the daemon reads the
// property only at boot.
type iwlanBoot struct {
	Schema  int    `json:"schema"`
	Boot    string `json:"boot"`
	Initial string `json:"initial"`
}

// iwlanValue returns "true" or "false", or "" when the phone has no such setting.
func iwlanValue() string {
	if info, err := os.Stat(netmgrPath); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	out, err := system("", "getprop", iwlanProperty)
	value := strings.TrimSpace(out)
	if err != nil || (value != "true" && value != "false") {
		return ""
	}
	return value
}

func (c *controller) iwlanBootRecord() (*iwlanBoot, error) {
	var saved iwlanBoot
	err := readPrivate(filepath.Join(c.run, "iwlan.json"), &saved)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("cannot read private run/iwlan.json")
	}
	if saved.Schema != schema || saved.Boot != c.boot {
		return nil, nil
	}
	return &saved, nil
}

func (c *controller) iwlanStatus() (state string, reboot bool) {
	value := iwlanValue()
	if value == "" {
		return "", false
	}
	state = "enabled"
	if value == "false" {
		state = "disabled"
	}
	saved, err := c.iwlanBootRecord()
	return state, err == nil && saved != nil && saved.Initial != value
}

func (c *controller) configureIWLAN(data []byte) error {
	var req struct {
		Disabled *bool `json:"disabled"`
	}
	if err := decode(data, &req); err != nil {
		return err
	}
	if req.Disabled == nil {
		return errors.New("IWLAN request requires disabled")
	}
	current := iwlanValue()
	if current == "" {
		return errors.New("IWLAN setting is unavailable on this phone")
	}
	want := "true"
	if *req.Disabled {
		want = "false"
	}
	if want == current {
		return nil
	}
	saved, err := c.iwlanBootRecord()
	if err != nil {
		return err
	}
	if saved == nil {
		if err := writePrivate(filepath.Join(c.run, "iwlan.json"), iwlanBoot{schema, c.boot, current}); err != nil {
			return errors.New("cannot save IWLAN boot state")
		}
	}
	if _, err := system("", "setprop", iwlanProperty, want); err != nil {
		return err
	}
	if iwlanValue() != want {
		return errors.New("Android did not confirm the IWLAN setting")
	}
	return nil
}
