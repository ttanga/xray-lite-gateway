package gateway

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	diagnosticLogFile        = "gateway-diagnostics.jsonl"
	diagnosticMaxBytes       = 2 << 20
	diagnosticVisibleEvents  = 48
)

type networkSnapshot struct {
	Interface            string `json:"interface,omitempty"`
	Upstream             string `json:"upstream,omitempty"`
	Address              string `json:"address,omitempty"`
	Subnet               string `json:"subnet,omitempty"`
	Routes               string `json:"ipv4_default_routes,omitempty"`
	Link                 string `json:"lan_link,omitempty"`
	Addresses            string `json:"ipv4_addresses,omitempty"`
	ReturnRoute          string `json:"return_route,omitempty"`
	ForwardingGlobal     string `json:"ipv4_forwarding_global,omitempty"`
	ForwardingInterface  string `json:"ipv4_forwarding_interface,omitempty"`
	IPv4Rules            string `json:"ipv4_policy_rules,omitempty"`
	PolicyRoutes         string `json:"gateway_route_table,omitempty"`
	ForwardHooksIPv4     string `json:"ipv4_forward_hooks,omitempty"`
	ForwardChainIPv4     string `json:"ipv4_forward_chain,omitempty"`
	CaptureHooksIPv4     string `json:"ipv4_capture_hooks,omitempty"`
	CaptureChainIPv4     string `json:"ipv4_capture_chain,omitempty"`
	ForwardHooksIPv6     string `json:"ipv6_forward_hooks,omitempty"`
	ForwardChainIPv6     string `json:"ipv6_forward_chain,omitempty"`
}

type diagnosticEvent struct {
	Time    time.Time        `json:"time"`
	Level   string           `json:"level"`
	Event   string           `json:"event"`
	Message string           `json:"message,omitempty"`
	Attempt uint64           `json:"attempt,omitempty"`
	Stage   string           `json:"stage,omitempty"`
	Network *networkSnapshot `json:"network,omitempty"`
}

type diagnosticLog struct {
	path string
	mu   sync.Mutex
}

func openDiagnosticLog(run string) (*diagnosticLog, error) {
	path := filepath.Join(run, diagnosticLogFile)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := f.Chmod(0600); err != nil {
		return nil, err
	}
	return &diagnosticLog{path: path}, nil
}

func (l *diagnosticLog) append(event diagnosticEvent) error {
	if l == nil {
		return errors.New("diagnostic log is unavailable")
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if info.Size() >= diagnosticMaxBytes {
		if err := f.Close(); err != nil {
			return err
		}
		backup := l.path + ".1"
		_ = os.Remove(backup)
		if err := os.Rename(l.path, backup); err != nil {
			return err
		}
		f, err = os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
	}
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	data, err := json.Marshal(event)
	if err == nil {
		_, err = f.Write(append(data, '\n'))
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func readAllDiagnosticEvents(run string) []diagnosticEvent {
	var events []diagnosticEvent
	for _, path := range []string{filepath.Join(run, diagnosticLogFile + ".1"), filepath.Join(run, diagnosticLogFile)} {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 4096), 64*1024)
		for scanner.Scan() {
			var event diagnosticEvent
			if json.Unmarshal(scanner.Bytes(), &event) == nil && !event.Time.IsZero() {
				events = append(events, event)
			}
		}
		_ = f.Close()
	}
	return events
}

func readDiagnosticEvents(run string) []diagnosticEvent {
	events := readAllDiagnosticEvents(run)
	if len(events) > diagnosticVisibleEvents {
		events = events[len(events)-diagnosticVisibleEvents:]
	}
	return events
}

func clipDiagnostic(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) > limit {
		return value[:limit] + "…"
	}
	return value
}

func defaultRouteSummary(routes string) string {
	var defaults []string
	for line := range strings.Lines(routes) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "default ") {
			defaults = append(defaults, line)
		}
	}
	if len(defaults) == 0 {
		return "no IPv4 default routes"
	}
	return strings.Join(defaults, "\n")
}

func interfaceAddressSummary(addresses, iface string) string {
	var selected, wireless, all []string
	for line := range strings.Lines(addresses) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		line = strings.TrimSpace(line)
		if iface != "" {
			if fields[1] == iface {
				selected = append(selected, line)
			}
			continue
		}
		all = append(all, line)
		name := fields[1]
		if strings.HasPrefix(name, "wlan") || strings.HasPrefix(name, "wifi") ||
			strings.HasPrefix(name, "ap") || strings.HasPrefix(name, "swlan") {
			wireless = append(wireless, line)
		}
	}
	if iface == "" {
		selected = wireless
		if len(selected) == 0 {
			selected = all
		}
	}
	if len(selected) == 0 {
		if iface == "" {
			return "no local IPv4 addresses"
		}
		return "no IPv4 address on " + iface
	}
	return strings.Join(selected, "\n")
}

func linkSummary(links string) string {
	var wireless, all []string
	for line := range strings.Lines(links) {
		line = strings.TrimSpace(line)
		all = append(all, line)
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimSuffix(fields[1], ":")
		if strings.HasPrefix(name, "wlan") || strings.HasPrefix(name, "wifi") ||
			strings.HasPrefix(name, "ap") || strings.HasPrefix(name, "swlan") {
			wireless = append(wireless, line)
		}
	}
	if len(wireless) > 0 {
		return strings.Join(wireless, "\n")
	}
	return strings.Join(all, "\n")
}

func captureNetworkDiagnostics(snapshot *networkSnapshot) {
	if snapshot == nil {
		return
	}
	run := func(tool string, args ...string) string {
		out, err := runAndroidCommand("", tool, args...)
		if err != nil {
			detail := err.Error()
			if exit, ok := err.(*exec.ExitError); ok && len(exit.Stderr) > 0 {
				detail += ": " + clipDiagnostic(string(exit.Stderr), 128)
			}
			return "error: " + clipDiagnostic(detail, 256)
		}
		return clipDiagnostic(out, 384)
	}
	snapshot.IPv4Rules = run("ip", "-4", "rule", "show")
	snapshot.PolicyRoutes = run("ip", "-4", "route", "show", "table", tableID)
	snapshot.ForwardHooksIPv4 = run("iptables", "-t", "filter", "-S", "FORWARD")
	snapshot.ForwardChainIPv4 = run("iptables", "-t", "filter", "-S", "XLG2_FORWARD")
	snapshot.CaptureHooksIPv4 = run("iptables", "-t", "mangle", "-S", "PREROUTING")
	snapshot.CaptureChainIPv4 = run("iptables", "-t", "mangle", "-S", "XLG2_CAPTURE")
	snapshot.ForwardHooksIPv6 = run("ip6tables", "-t", "filter", "-S", "FORWARD")
	snapshot.ForwardChainIPv6 = run("ip6tables", "-t", "filter", "-S", "XLG2_FORWARD")
}

func (c *controller) logDiagnostic(level, name, message string, attempt uint64, stage string, network *networkSnapshot) {
	if c.diag == nil {
		return
	}
	err := c.diag.append(diagnosticEvent{
		Time: time.Now().UTC(), Level: level, Event: name,
		Message: clipDiagnostic(message, 1024), Attempt: attempt, Stage: stage, Network: network,
	})
	if err != nil {
		c.diagError = clipDiagnostic(err.Error(), 256)
	}
}
