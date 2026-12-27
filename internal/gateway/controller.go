package gateway

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
)

var Version = "0.2.0-dev"

const Home = "/data/adb/xray-lite/product"

var errReservedPort = errors.New("listener port is reserved for the local API")

var regexpVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}([-+][A-Za-z0-9.-]+)?$`)

type status struct {
	Desired             bool                     `json:"desired_running"`
	Recovering          bool                     `json:"recovering"`
	WaitingNetwork      bool                     `json:"waiting_network"`
	LastError           string                   `json:"last_error,omitempty"`
	LowLatencyErr       string                   `json:"low_latency_error,omitempty"`
	APIVersion          int                      `json:"api_version,omitempty"`
	Controller          string                   `json:"controller,omitempty"`
	APIListening        bool                     `json:"api_listening"`
	Schema              int                      `json:"schema"`
	OK                  bool                     `json:"ok"`
	State               string                   `json:"state"`
	GatewayVersion      string                   `json:"gateway_version"`
	XrayVersion         string                   `json:"xray_version"`
	StoredProfile       string                   `json:"stored_profile"`
	ActiveProfile       string                   `json:"active_profile"`
	RunningProfile      string                   `json:"running_profile"`
	ProfileHealth       map[string]string        `json:"profile_health"`
	ProfileServers      map[string]string        `json:"profile_servers"`
	ProfileChecked      map[string]time.Time     `json:"profile_checked"`
	ProfileProbeKinds   map[string]string        `json:"profile_probe_kinds,omitempty"`
	ProfilePorts        map[string]int           `json:"profile_ports,omitempty"`
	ActiveProbeFailures int                      `json:"active_probe_failures"`
	HILProfileOps       bool                     `json:"hil_profile_ops"`
	Profiles            []string                 `json:"profiles"`
	ActiveChain         string                   `json:"active_chain"`
	RunningChain        string                   `json:"running_chain"`
	Chains              map[string][]string      `json:"chains"`
	Switching           bool                     `json:"switching"`
	SwitchError         string                   `json:"switch_error,omitempty"`
	SwitchTiming        *vpnSwitchTiming         `json:"switch_timing,omitempty"`
	SwitchCleanup       bool                     `json:"switch_cleanup_pending"`
	SelectionPending    bool                     `json:"selection_pending"`
	FailoverEvents      []failoverEvent          `json:"failover_events"`
	PID                 int                      `json:"xray_pid"`
	Settings            Settings                 `json:"settings"`
	LAN                 *plan                    `json:"lan,omitempty"`
	GuardIPv4           bool                     `json:"guard_ipv4"`
	GuardIPv6           bool                     `json:"guard_ipv6"`
	ListenerGuard       bool                     `json:"listener_guard"`
	Capture             bool                     `json:"capture"`
	PolicyRouting       bool                     `json:"policy_routing"`
	Listeners           bool                     `json:"listeners"`
	LowLatency          string                   `json:"low_latency"`
	Message             string                   `json:"message"`
	EditLink            string                   `json:"edit_link,omitempty"`
	ProfileLatencyMS    map[string]int64         `json:"profile_latency_ms"`
	Traffic             map[string]trafficSample `json:"traffic"`
	UptimeSeconds       int64                    `json:"uptime_seconds"`
	Checks              map[string]checkStats    `json:"checks"`
	DiagnosticEvents    []diagnosticEvent        `json:"diagnostic_events"`
	DiagnosticsError    string                   `json:"diagnostics_error,omitempty"`
}

func baseStatus(state string) status {
	return status{Schema: schema, OK: true, State: state, GatewayVersion: Version, Profiles: []string{},
		Chains: map[string][]string{}, FailoverEvents: []failoverEvent{},
		Settings: defaults(), LowLatency: "unknown"}
}

type controller struct {
	home, run, xray, boot   string
	child                   *child
	runningProfile, version string
	failure                 string
	intentError             string
	llOwned, llUncertain    bool
	apiListening            bool
	desired, waitingNetwork bool
	guardPending            bool
	suspended               bool
	restartPending          bool
	handlers                vpnHandlers
	switching               *vpnSwitch
	switchTiming            *vpnSwitchTiming
	switchError             string
	retired                 vpnHandlers
	pendingSelection        *vpnSelection
	hilCleanupFailed        bool
	retryAt, startedAt      time.Time
	backoff                 time.Duration
	lowLatencyError         string
	chain                   *chainRun
	health                  *healthCheck
	auxHealth               map[int]*healthCheck
	stats                   trafficState
	checks                  map[string]checkStats

	failoverEvents         []failoverEvent
	diag                   *diagnosticLog
	diagError              string
	recoveryAttempts       uint64
	lastNetworkDiagnostic time.Time
	lastNetworkError       string
}

type savedPlan struct {
	Schema int    `json:"schema"`
	Boot   string `json:"boot"`
	Plan   plan   `json:"plan"`
}

func (c *controller) settings() (Settings, error) {
	var s Settings
	if err := readPrivate(filepath.Join(c.home, "settings.json"), &s); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return defaults(), nil
		}
		return defaults(), errors.New("cannot read private settings.json")
	}
	if err := s.validate(); err != nil {
		return defaults(), err
	}
	// The selected upstream interface is runtime state. Always rediscover it
	// from Android routing tables instead of pinning a possibly stale wlan name.
	s.LAN.Interface = ""
	return s, nil
}

func (c *controller) profiles() (Profiles, error) {
	var p Profiles
	if err := readPrivate(filepath.Join(c.home, "profiles.json"), &p); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Profiles{Schema: schema, Entries: make(map[string]Profile)}, nil
		}
		return p, errors.New("cannot read private profiles.json")
	}
	if p.Schema != schema || p.Entries == nil || len(p.Entries) > maxProfiles ||
		(len(p.Entries) > 0 && !namePattern.MatchString(p.Active)) {
		return p, errors.New("invalid VPN profile store or schema")
	}
	for name, value := range p.Entries {
		if !namePattern.MatchString(name) || value.validate() != nil {
			return p, errors.New("invalid value in VPN profile store")
		}
	}
	if p.Active != "" {
		if _, ok := p.Entries[p.Active]; !ok {
			return p, errors.New("active VPN profile is missing")
		}
	}
	if len(p.Chains) > 32 || (p.ActiveChain != "" && p.Chains[p.ActiveChain] == nil) {
		return p, errors.New("invalid VPN chain selection or store")
	}
	for name, members := range p.Chains {
		if err := p.validateChain(name, members); err != nil {
			return p, err
		}
	}
	return p, nil
}

func (c *controller) network() (*plan, error) {
	var saved savedPlan
	err := readPrivate(filepath.Join(c.run, "lan.json"), &saved)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || saved.Schema != schema || saved.Boot == "" {
		return nil, errors.New("cannot verify LAN ownership in run/lan.json")
	}
	if saved.Boot != c.boot {
		return nil, nil
	}
	p := saved.Plan
	s := Settings{Schema: schema, LAN: p.LAN}
	if s.validate() != nil || p.Interface == "" || p.Source == "" || !p.Address.Is4() ||
		!p.Subnet.Contains(p.Address) || p.Subnet != p.Subnet.Masked() || !p.Upstream.Is4() ||
		!p.Subnet.Contains(p.Upstream) || len(p.Local) == 0 {
		return nil, errors.New("invalid LAN ownership record")
	}
	for _, address := range p.Local {
		if !address.Is4() {
			return nil, errors.New("invalid local address in LAN ownership record")
		}
	}
	return &p, nil
}

func (c *controller) config(port int) (string, []byte, error) {
	var name string
	var cfg []byte
	if c.chain != nil {
		cfg = renderVPN(c.chain.profiles, port, c.run, -1)
	} else {
		profiles, err := c.profiles()
		if err != nil {
			return "", nil, err
		}
		if profiles.ActiveChain != "" {
			cfg = renderVPN(newChainRun(profiles).profiles, port, c.run, -1)
		} else {
			name = profiles.Active
			if name == "" {
				return "", nil, errors.New("import and select a VPN profile")
			}
			cfg = renderVPN([]Profile{profiles.Entries[name]}, port, c.run, 0)
		}
	}
	if occupied, _, err := listenerState(localSocksPort); err != nil {
		return "", nil, err
	} else if occupied && c.pid() == 0 {
		return "", nil, errors.New("local SOCKS port 10808 is already in use")
	}
	if err := private(c.xray, 0700); err != nil {
		return "", nil, errors.New("missing or unsafe ARM64 Xray executable")
	}
	if err := testXray(c.xray, cfg); err != nil {
		return "", nil, err
	}
	return name, cfg, nil
}

func (c *controller) prepare(s Settings, saved *plan, ownedPID int) (plan, error) {
	p, err := observe(s.LAN)
	if err != nil {
		return p, err
	}
	current := p
	if saved != nil {
		if err := canMovePlan(*saved, p); err != nil {
			return p, err
		}
		current = *saved
	}
	return p, c.inspectPlan(current, saved != nil, ownedPID)
}

func (c *controller) inspectPlan(p plan, owned bool, ownedPID int) error {
	if err := checkConflicts(c.xray, ownedPID); err != nil {
		return err
	}
	if _, _, err := p.routes(owned); err != nil {
		return err
	}
	for _, f := range p.firewall() {
		if _, err := f.inspect(owned, false); err != nil {
			return err
		}
	}
	return nil
}

func (c *controller) preflight() error {
	s, err := c.settings()
	if err != nil {
		return err
	}
	saved, err := c.network()
	if err != nil {
		return err
	}
	if s.LAN.Port == apiPort {
		return errReservedPort
	}
	p, err := c.prepare(s, saved, c.pid())
	if err != nil {
		return err
	}
	firewall := p.firewall()
	if saved != nil {
		firewall[3] = saved.firewall()[3]
	}
	for _, f := range firewall {
		if err := f.apply(false, true); err != nil {
			return err
		}
	}
	occupied, _, err := listenerState(p.Port)
	if err != nil {
		return err
	}
	if occupied && c.pid() == 0 {
		return errors.New("transparent listener port is in use")
	}
	if _, _, err = c.config(p.Port); err != nil {
		return err
	}
	if s.LowLatency {
		_, err = lowLatencyMode()
	}
	return err
}

func guards(p plan) error {
	f := p.firewall()
	// Attempt both families even if one command fails.
	return errors.Join(f[0].apply(false, false), f[1].apply(false, false))
}

func (c *controller) start() (result error) {
	stage := "settings"
	c.logDiagnostic("info", "start.begin", "Starting gateway dataplane", c.recoveryAttempts, stage, nil)
	defer func() {
		if result != nil {
			c.logDiagnostic("error", "start.failed", result.Error(), c.recoveryAttempts, stage, nil)
		} else {
			c.logDiagnostic("info", "start.completed", "Start procedure completed; VPN-chain readiness is tracked separately", c.recoveryAttempts, "complete", nil)
		}
	}()
	s, err := c.settings()
	if err != nil {
		return err
	}
	stage = "lan_reconciliation"
	p, err := c.reconcileLAN(s)
	if err != nil {
		return err
	}
	stage = "profile_configuration"
	if c.chain == nil && c.pid() == 0 {
		profiles, err := c.profiles()
		if err != nil {
			return err
		}
		if profiles.ActiveChain != "" {
			if err := private(c.xray, 0700); err != nil {
				return errors.New("missing or unsafe ARM64 Xray executable")
			}
			c.chain = newChainRun(profiles)
		}
	}
	chain := c.chain
	if chain != nil && c.pid() == 0 {
		c.cancelHealthCheck()
		chain.resetHealth()
	}
	if chain != nil && (chain.active < 0 || chain.active != chain.applied) {
		c.runningProfile = ""
		if err := c.quiesceCapture(&p); err != nil {
			return err
		}
	}
	var cfg []byte
	var profile string
	stage = "listener_preflight"
	if c.pid() == 0 {
		occupied, _, err := listenerState(p.Port)
		if err != nil {
			return err
		}
		if occupied {
			return errors.New("transparent listener port is in use")
		}
		profile, cfg, err = c.config(p.Port)
		if err != nil {
			return err
		}
	}
	stage = "listener_guard"
	f := p.firewall()
	if err := f[2].apply(false, false); err != nil {
		return errors.Join(err, c.quiesceCapture(&p))
	}
	stage = "policy_routing"
	if err := p.setRoutes(true); err != nil {
		return errors.Join(err, c.quiesceCapture(&p))
	}
	if err := p.verifyRoute(); err != nil {
		return errors.Join(err, c.quiesceCapture(&p))
	}
	stage = "xray_process"
	if c.pid() == 0 {
		c.handlers = vpnHandlers{count: 1}
		if chain != nil {
			c.handlers.count = len(chain.profiles)
		}
		c.retired = vpnHandlers{}
		c.child, err = c.startXray(cfg)
		if err != nil {
			return err
		}
		c.runningProfile = profile
		c.startedAt = time.Now()
	}
	stage = "xray_listeners"
	if err := c.waitListeners(p.Port); err != nil {
		return errors.Join(err, c.stop(false))
	}
	stage = "vpn_chain_route"
	if chain != nil {
		if chain.active != chain.applied {
			if err := c.applyChainRoute(); err != nil {
				chain.applied = unknownRoute
				return err
			}
			chain.applied = chain.active
		}
		if chain.active < 0 {
			return nil
		}
	}
	stage = "tproxy_capture"
	if err := f[3].apply(false, false); err != nil {
		return errors.Join(err, c.quiesceCapture(&p))
	}
	if chain != nil {
		c.runningProfile = chain.names[chain.active]
	}
	stage = "wifi_low_latency"
	if s.LowLatency {
		c.lowLatencyError = errorText(c.enableLowLatency())
		if c.lowLatencyError != "" {
			c.logDiagnostic("warn", "network.low_latency_unavailable", c.lowLatencyError, c.recoveryAttempts, stage, nil)
		}
	}
	return nil
}

func (c *controller) waitListeners(port int) error {
	until := time.Now().Add(5 * time.Second)
	for c.child.running() && time.Now().Before(until) {
		_, ready, err := listenerState(port)
		if err != nil {
			return err
		}
		if ready && c.child.running() {
			return nil
		}
		select {
		case <-c.child.done:
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errors.New("Xray exited or did not open both loopback listeners")
}

func (c *controller) pid() int {
	if c.child.running() {
		return c.child.process.Pid
	}
	return 0
}

// crashXray is an explicit HIL operation against the owned child only.
func (c *controller) crashXray() error {
	if c.report().State != "running" || !c.child.running() {
		return errors.New("Xray and LAN protection must be ready for a HIL crash")
	}
	if err := c.child.process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return errors.New("could not kill the owned Xray process")
	}
	select {
	case <-c.child.done:
		return nil
	case <-time.After(2 * time.Second):
		return errors.New("owned Xray process did not exit")
	}
}

func (c *controller) stop(clean bool) error {
	c.cancelSwitch()
	p, err := c.network()
	if err != nil {
		return errors.Join(err, c.child.stop(3*time.Second))
	}
	if p != nil {
		err = errors.Join(guards(*p), p.firewall()[3].apply(true, false))
	}
	if err := errors.Join(err, c.child.stop(3*time.Second)); err != nil {
		return err
	}
	c.child, c.runningProfile, c.failure = nil, "", ""
	c.retired = vpnHandlers{}
	socketErr := c.clearXraySockets()
	if p == nil {
		c.lowLatencyError = errorText(c.disableLowLatency())
		if clean {
			c.guardPending = false
		}
		return socketErr
	}
	f := p.firewall()
	if err := p.setRoutes(false); err != nil {
		return err
	}
	if err := f[2].apply(true, false); err != nil {
		return err
	}
	c.lowLatencyError = errorText(c.disableLowLatency())
	if clean {
		if err := f[1].apply(true, false); err != nil {
			return err
		}
		if err := f[0].apply(true, false); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(c.run, "lan.json")); err != nil {
			return err
		}
		c.guardPending = false
	}
	return socketErr
}

func (c *controller) report() status {
	s := baseStatus("stopped")
	s.HILProfileOps = true
	s.APIVersion, s.Controller, s.APIListening = apiVersion, "running", c.apiListening
	s.Desired, s.WaitingNetwork = c.desired, c.waitingNetwork
	s.Switching, s.SwitchError = c.switching != nil, c.switchError
	if c.switchTiming != nil {
		timing := *c.switchTiming
		s.SwitchTiming = &timing
	}
	s.SwitchCleanup = c.retired.count > 0
	s.Recovering, s.LastError = !c.retryAt.IsZero(), c.failure
	if s.LastError == "" {
		s.LastError = c.intentError
	}
	s.LowLatencyErr = c.lowLatencyError
	s.FailoverEvents = append(s.FailoverEvents, c.failoverEvents...)
	s.DiagnosticEvents = readDiagnosticEvents(c.run)
	s.DiagnosticsError = c.diagError
	if c.chain != nil {
		s.RunningChain = c.chain.name
		s.ProfileHealth = make(map[string]string)
		s.ProfileChecked = make(map[string]time.Time)
		s.ProfileProbeKinds = make(map[string]string)
		s.ProfileLatencyMS = make(map[string]int64)
		s.ActiveProbeFailures = c.chain.failures
		for i, name := range c.chain.names {
			if i < len(c.chain.results) {
				s.ProfileHealth[name] = c.chain.results[i]
				if !c.chain.checked[i].IsZero() {
					s.ProfileChecked[name] = c.chain.checked[i]
				}
			}
			if i < len(c.chain.latencyMS) && c.chain.latencyMS[i] > 0 {
				s.ProfileLatencyMS[name] = c.chain.latencyMS[i]
			}
			if kind := c.chain.probeKinds[i]; kind != "" {
				s.ProfileProbeKinds[name] = kind
			}
			if c.auxHealth[i] != nil {
				s.ProfileHealth[name] = "checking"
			}
			if c.health != nil && c.health.index == i {
				s.ProfileHealth[name] = "checking"
			}

		}
	}
	var err error
	s.Settings, err = c.settings()
	if err != nil {
		s.State, s.Message = "error", err.Error()
	}
	if profiles, err := c.profiles(); err == nil {
		s.StoredProfile = profiles.Active
		if c.pendingSelection != nil {
			c.pendingSelection.set(&profiles)
		}
		s.ActiveChain = profiles.ActiveChain
		if s.ActiveChain == "" {
			s.ActiveProfile = profiles.Active
		}
		if profiles.Chains != nil {
			s.Chains = profiles.Chains
		}
		s.SelectionPending = c.pendingSelection != nil
		if c.chain != nil {
			s.SelectionPending = s.SelectionPending || c.chain.name != s.ActiveChain ||
				!slices.Equal(c.chain.names, profiles.Chains[s.ActiveChain])
			for i, name := range c.chain.names {
				s.SelectionPending = s.SelectionPending || !reflect.DeepEqual(c.chain.profiles[i], profiles.Entries[name])
			}
		} else if c.pid() != 0 {
			s.SelectionPending = s.SelectionPending || s.ActiveChain != "" || c.runningProfile != s.ActiveProfile
		}
		s.ProfileServers = make(map[string]string)
		s.ProfilePorts = make(map[string]int)
		for name, profile := range profiles.Entries {
			s.ProfileServers[name] = profile.Server
			s.ProfilePorts[name] = profile.Port
			s.Profiles = append(s.Profiles, name)
		}
		slices.Sort(s.Profiles)
	} else {
		s.State, s.Message = "error", err.Error()
	}
	if c.version == "" && private(c.xray, 0700) == nil {
		c.version = xrayVersion(c.xray)
	}
	s.XrayVersion = c.version
	s.PID = c.pid()
	if s.PID != 0 && !c.startedAt.IsZero() {
		s.UptimeSeconds = int64(time.Since(c.startedAt).Seconds())
	}
	if c.stats.child == c.child && s.PID != 0 {
		s.Traffic = c.stats.samples
	}
	s.Checks = make(map[string]checkStats, len(c.checks))
	for name, value := range c.checks {
		s.Checks[name] = value
	}
	if s.PID != 0 {
		s.RunningProfile = c.runningProfile
	}
	p, err := c.network()
	if err != nil {
		s.State, s.Message = "error", err.Error()
		return s
	}
	s.LAN = p
	if c.child != nil && s.PID == 0 {
		s.State, s.Message = "error", c.child.exitMessage()
	}
	if p != nil {
		f := p.firewall()
		flags := []*bool{&s.GuardIPv4, &s.GuardIPv6, &s.ListenerGuard, &s.Capture}
		for i, firewall := range f {
			edits, err := firewall.inspect(true, false)
			*flags[i] = err == nil && len(edits) == 0
		}
		rule, route, err := p.routes(true)
		s.PolicyRouting = err == nil && rule && route
		if s.PID != 0 {
			_, s.Listeners, _ = listenerState(p.Port)
		}
	}
	protected := s.PID != 0 && s.GuardIPv4 && s.GuardIPv6 && s.ListenerGuard && s.PolicyRouting && s.Listeners
	routeReady := c.chain == nil || (c.chain.active >= 0 && c.chain.active == c.chain.applied)
	switch {
	case protected && s.Capture && routeReady:
		if s.State == "stopped" {
			s.State = "running"
		}
	case protected && !s.Capture && c.chain != nil && c.chain.active < 0 && c.chain.applied == c.chain.active:
		if s.State == "stopped" {
			s.State = "waiting_vpn"
		}
	case s.PID != 0 || s.Capture || s.ListenerGuard || s.PolicyRouting || (p != nil && (!s.GuardIPv4 || !s.GuardIPv6)):
		if s.Message == "" {
			s.State, s.Message = "error", "local Xray or LAN protection is incomplete; read check output"
		}
	}
	if s.LastError != "" {
		s.State, s.Message = "error", s.LastError
	}
	if s.PID != 0 && !c.child.running() {
		s.State, s.Message, s.PID, s.RunningProfile, s.Listeners = "error", c.child.exitMessage(), 0, "", false
	}
	if c.desired && c.waitingNetwork {
		s.State = "waiting_network"
	} else if c.desired && s.Recovering {
		s.State = "recovering"
	}
	if c.chain != nil && s.State != "running" {
		s.RunningProfile = ""
	}
	if s.Message == "" && s.SwitchError != "" {
		s.Message = s.SwitchError
	}
	if mode, err := wifiMode(); err != nil {
		s.LowLatency = "unknown"
	} else if mode == "4" {
		s.LowLatency = "verified"
	} else {
		s.LowLatency = "inactive"
		c.llOwned = false
	}
	return s
}

func (c *controller) configure(data []byte) error {
	old, oldErr := c.settings()
	s := defaults()
	s.Schema, s.Autostart = 0, old.Autostart
	s.LowLatency = old.LowLatency
	if err := decode(data, &s); err != nil {
		return err
	}
	if err := s.validate(); err != nil {
		return err
	}
	// Persist Auto, never the interface observed during a previous run.
	s.LAN.Interface = ""
	if s.LAN.Port == apiPort {
		return errReservedPort
	}
	p, err := c.network()
	if err != nil {
		return err
	}
	if oldErr == nil && p != nil && old.LAN != s.LAN {
		return errors.New("remove the client route and use cleanup before changing LAN settings")
	}
	if s.Autostart {
		if err := installService(); err != nil {
			return err
		}
	}
	if err := writePrivate(filepath.Join(c.home, "settings.json"), s); err != nil {
		return errors.New("cannot save private settings")
	}
	if s.Autostart && !c.suspended {
		if err := startSupervisor(); err != nil {
			return err
		}
	}
	if !s.LowLatency {
		c.lowLatencyError = errorText(c.disableLowLatency())
	} else if c.pid() != 0 {
		c.lowLatencyError = errorText(c.enableLowLatency())
	}
	return nil
}

func (c *controller) updateProfiles(action string, data []byte) error {
	var req struct {
		Name         string `json:"name"`
		Link         string `json:"link,omitempty"`
		Chain        bool   `json:"chain,omitempty"`
		Apply        bool   `json:"apply,omitempty"`
		OriginalName string `json:"original_name,omitempty"`
		Restart      bool   `json:"restart,omitempty"`
	}
	if err := decode(data, &req); err != nil {
		return err
	}
	if (req.Chain && !validChainName(req.Name)) || (!req.Chain && !namePattern.MatchString(req.Name)) {
		return errors.New("profile name must contain 1..64 ASCII letters, digits, dashes or underscores")
	}
	profiles, err := c.profiles()
	if err != nil {
		return err
	}
	if action == "delete" {
		if req.Chain || req.Link != "" {
			return errors.New("invalid delete request")
		}
		if _, ok := profiles.Entries[req.Name]; !ok {
			return errors.New("VPN profile does not exist")
		}
		for name, members := range profiles.Chains {
			if slices.Contains(members, req.Name) {
				return fmt.Errorf("Profile is used by chain %s", name)
			}
		}
		if c.runningProfile == req.Name || (c.chain != nil && slices.Contains(c.chain.names, req.Name)) {
			return errors.New("Stop or restart Gateway before deleting this profile")
		}
		delete(profiles.Entries, req.Name)
		if profiles.Active == req.Name {
			profiles.Active = ""
			var names []string
			for name := range profiles.Entries {
				names = append(names, name)
			}
			slices.Sort(names)
			if len(names) > 0 {
				profiles.Active = names[0]
			}
		}
		return c.saveProfiles(profiles)
	}
	if action == "import" {
		if req.OriginalName != "" {
			old, exists := profiles.Entries[req.OriginalName]
			if !exists || req.Chain {
				return errors.New("VPN profile does not exist")
			}
			if req.Name != req.OriginalName {
				if _, exists := profiles.Entries[req.Name]; exists {
					return errors.New("profile name already exists")
				}
			}
			loaded := c.desired && (c.runningProfile == req.OriginalName || (c.chain != nil && slices.Contains(c.chain.names, req.OriginalName)) || (profiles.ActiveChain == "" && profiles.Active == req.OriginalName) || slices.Contains(profiles.Chains[profiles.ActiveChain], req.OriginalName))
			if loaded && !req.Restart {
				return errors.New("Gateway restart confirmation required")
			}
			p := old
			if req.Link != old.shareLink(req.OriginalName) {
				p, err = importVLESS(req.Link)
				if err != nil {
					return err
				}
				if err := private(c.xray, 0700); err != nil {
					return errors.New("missing or unsafe ARM64 Xray executable")
				}
				if err := testXray(c.xray, renderXray(p, defaults().LAN.Port)); err != nil {
					return err
				}
				p.OriginalLink = req.Link
			}
			delete(profiles.Entries, req.OriginalName)
			profiles.Entries[req.Name] = p
			if profiles.Active == req.OriginalName {
				profiles.Active = req.Name
			}
			for _, members := range profiles.Chains {
				for i, name := range members {
					if name == req.OriginalName {
						members[i] = req.Name
					}
				}
			}
			return c.applyProfiles(profiles)
		}
		if req.Chain {
			return errors.New("import requires a VPN profile")
		}
		if _, ok := profiles.Entries[req.Name]; !ok && len(profiles.Entries) >= maxProfiles {
			return errors.New("profile store is full")
		}
		p, err := importVLESS(req.Link)
		if err != nil {
			return err
		}
		if err := c.checkProfile(p); err != nil {
			return err
		}
		p.OriginalLink = req.Link
		profiles.Entries[req.Name] = p
		if profiles.ActiveChain == "" && (!c.desired || profiles.Active == "") {
			profiles.Active = req.Name
		}
		return c.applyProfiles(profiles)
	}
	selection := vpnSelection{req.Name, req.Chain}
	if err := selection.validate(profiles); err != nil {
		return err
	}
	if !req.Apply {
		c.switchError, c.switchTiming = "", nil
		c.pendingSelection = nil
		if c.desired && c.pid() != 0 {
			// Existing CLI/API clients use Select followed by Restart.
			if selection != selectionOf(profiles) {
				c.pendingSelection = &selection
			}
			return nil
		}
		selection.set(&profiles)
		return c.saveProfiles(profiles)
	}
	selection.set(&profiles)
	c.pendingSelection = nil
	c.switchError, c.switchTiming = "", nil
	return c.applyProfiles(profiles)
}

func (c *controller) checkProfile(profile Profile) error {
	if err := private(c.xray, 0700); err != nil {
		return errors.New("missing or unsafe ARM64 Xray executable")
	}
	return testXray(c.xray, renderXray(profile, defaults().LAN.Port))
}

func (c *controller) saveProfiles(profiles Profiles) error {
	if err := writePrivate(filepath.Join(c.home, "profiles.json"), profiles); err != nil {
		return errors.New("cannot save private profiles")
	}
	return nil
}

var modeLine = regexp.MustCompile(`(?mi)^\s*Current operation mode:\s*([0-9]+)[ \t]*\r?$`)

func wifiMode() (string, error) {
	out, err := system("", "dumpsys", "wifi")
	match := modeLine.FindAllStringSubmatch(out, -1)
	if err != nil || len(match) != 1 {
		return "", errors.New("cannot verify Wi-Fi Low Latency mode in dumpsys")
	}
	return match[0][1], nil
}

func lowLatencyMode() (string, error) {
	help, err := androidOutput("", "cmd", "wifi", "help")
	if !wifiHelpSupportsLowLatency(help, err) {
		return "", errors.New("Wi-Fi Low Latency command is unavailable")
	}
	return wifiMode()
}

func wifiHelpSupportsLowLatency(help string, err error) bool {
	if err == nil {
		return strings.Contains(help, "force-low-latency-mode")
	}
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.ExitCode() == 255 &&
		(strings.Contains(help, "force-low-latency-mode") || strings.Contains(string(exit.Stderr), "force-low-latency-mode"))
}

func (c *controller) enableLowLatency() error {
	mode, err := lowLatencyMode()
	if err != nil || mode == "4" {
		return err
	}
	if mode != "0" {
		return errors.New("Wi-Fi mode is already managed by another setting")
	}
	c.llOwned = false
	c.llUncertain = true
	if _, err := system("", "cmd", "wifi", "force-low-latency-mode", "enabled"); err != nil {
		return errors.New("could not enable Wi-Fi Low Latency")
	}
	mode, err = wifiMode()
	if err != nil || mode != "4" {
		return errors.New("Android did not confirm Wi-Fi Low Latency mode 4")
	}
	c.llOwned, c.llUncertain = true, false
	return nil
}

func (c *controller) disableLowLatency() error {
	if !c.llOwned {
		if c.llUncertain {
			return errors.New("Wi-Fi Low Latency ownership is uncertain; inspect Android Wi-Fi mode")
		}
		return nil
	}
	mode, err := wifiMode()
	if err != nil {
		return err
	}
	if mode == "4" {
		if _, err := system("", "cmd", "wifi", "force-low-latency-mode", "disabled"); err != nil {
			return err
		}
		mode, err = wifiMode()
		if err != nil || mode == "4" {
			return fmt.Errorf("Android did not confirm that Wi-Fi Low Latency was released")
		}
	}
	c.llOwned = false
	return nil
}
