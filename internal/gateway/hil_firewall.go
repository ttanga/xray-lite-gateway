package gateway

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const hilVPNChain = "XLG2_HIL_VPN"
const hilVPNHook = "-A OUTPUT -j " + hilVPNChain

var hilVPNRule = regexp.MustCompile(`^-A ` + hilVPNChain + ` -d ([0-9.]+)/32 -p tcp -m tcp --dport ([0-9]{1,5}) -j DROP$`)

func hilVPNRules() ([]string, error) {
	list, err := system("", "iptables", "-w", "5", "-t", "filter", "-S")
	if err != nil {
		return nil, err
	}
	var rules []string
	for line := range strings.Lines(list) {
		words := strings.Fields(line)
		if len(words) >= 2 && (words[1] == hilVPNChain || after(words, "-j") == hilVPNChain || after(words, "-g") == hilVPNChain) {
			rules = append(rules, strings.TrimSpace(line))
		}
	}
	return rules, nil
}

func clearHILVPN() error {
	rules, err := hilVPNRules()
	if err != nil || len(rules) == 0 {
		return err
	}
	var edits []string
	var chain bool
	for _, rule := range rules {
		switch rule {
		case "-N " + hilVPNChain:
			chain = true
		case hilVPNHook:
			edits = append(edits, "-D"+rule[2:])
		default:
			match := hilVPNRule.FindStringSubmatch(rule)
			if match != nil {
				address, err := netip.ParseAddr(match[1])
				port, _ := strconv.Atoi(match[2])
				if err == nil && address.Is4() && port > 0 && port <= 65535 {
					edits = append(edits, "-D"+rule[2:])
					continue
				}
			}
			return fmt.Errorf("unexpected reference or rule for %s: %s", hilVPNChain, rule)
		}
	}
	if chain {
		edits = append(edits, "-X "+hilVPNChain)
	}
	input := "*filter\n" + strings.Join(edits, "\n") + "\nCOMMIT\n"
	_, applyErr := system(input, "iptables-restore", "--noflush", "--wait=5")
	remaining, err := hilVPNRules()
	if len(remaining) != 0 {
		err = fmt.Errorf("HIL rules remain: %s", strings.Join(remaining, ", "))
	}
	return errors.Join(applyErr, err)
}

func (c *controller) startExplicit(restart bool) error {
	if err := clearHILVPN(); err != nil {
		c.hilCleanupFailed = true
		c.resetChain()
		err = errors.Join(fmt.Errorf("cannot verify HIL VPN cleanup: %w", err), c.stop(false))
		c.failure = err.Error()
		return err
	}
	if err := c.setDesired(true); err != nil {
		return err
	}
	if err := c.resume(); err != nil {
		return err
	}
	c.hilCleanupFailed = false
	// Only an explicit user Start/Restart may authorize moving an owned LAN
	// plan to a different interface or listener port.
	c.allowLANMigration = true
	c.switchError, c.switchTiming = "", nil
	if c.pendingSelection != nil {
		p, err := c.profiles()
		if err != nil {
			return err
		}
		selection := *c.pendingSelection
		c.pendingSelection = nil
		if err := selection.validate(p); err != nil {
			return err
		}
		selection.set(&p)
		return c.applyProfiles(p)
	}
	if restart {
		c.restartPending = true
	}
	return c.attemptStart(time.Now())
}
