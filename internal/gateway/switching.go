package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"
)

type vpnSelection struct {
	name  string
	chain bool
}

func selectionOf(p Profiles) vpnSelection {
	if p.ActiveChain != "" {
		return vpnSelection{p.ActiveChain, true}
	}
	return vpnSelection{p.Active, false}
}

func (s vpnSelection) set(p *Profiles) {
	if s.chain {
		p.ActiveChain = s.name
	} else {
		p.Active, p.ActiveChain = s.name, ""
	}
}

func (s vpnSelection) validate(p Profiles) error {
	if s.chain {
		if p.Chains[s.name] == nil {
			return errors.New("VPN chain does not exist")
		}
	} else if _, ok := p.Entries[s.name]; !ok {
		return errors.New("VPN profile does not exist")
	}
	return nil
}

func sameVPN(old, next Profiles) bool {
	selected := selectionOf(old)
	if selected != selectionOf(next) {
		return false
	}
	if !selected.chain {
		return reflect.DeepEqual(old.Entries[old.Active], next.Entries[next.Active])
	}
	members := old.Chains[selected.name]
	if !slices.Equal(members, next.Chains[selected.name]) {
		return false
	}
	for _, name := range members {
		if !reflect.DeepEqual(old.Entries[name], next.Entries[name]) {
			return false
		}
	}
	return true
}

type vpnSwitchTiming struct {
	StartedAt  time.Time        `json:"started_at"`
	PreparedAt *time.Time       `json:"prepared_at,omitempty"`
	CutoverAt  *time.Time       `json:"cutover_at,omitempty"`
	FinishedAt *time.Time       `json:"finished_at,omitempty"`
	PreparedMS *int64           `json:"prepared_ms,omitempty"`
	CutoverMS  *int64           `json:"cutover_ms,omitempty"`
	FinishedMS *int64           `json:"finished_ms,omitempty"`
	Candidates []candidateCheck `json:"candidates,omitempty"`
	CleanupErr string           `json:"cleanup_error,omitempty"`
}

func (t *vpnSwitchTiming) mark(at time.Time, stamp **time.Time, elapsed **int64) {
	ms, utc := at.Sub(t.StartedAt).Milliseconds(), at.UTC()
	*stamp, *elapsed = &utc, &ms
}

type candidateCheck struct {
	Profile   string    `json:"profile"`
	CheckedAt time.Time `json:"checked_at"`
	LatencyMS int64     `json:"latency_ms"`
	Outcome   string    `json:"outcome"`
}

type vpnSwitch struct {
	child    *child
	next     Profiles
	chain    *chainRun
	handlers vpnHandlers
	cancel   context.CancelFunc
	result   chan switchPreparation
}

type vpnProbe struct {
	at      time.Time
	ms      int64
	outcome string
}

func (p vpnProbe) healthy() bool { return p.outcome == "available" }

type switchPreparation struct {
	index  int
	probes []vpnProbe
	err    error
}

func (c *controller) applyProfiles(next Profiles) error {
	old, err := c.profiles()
	if err != nil {
		return err
	}
	if !c.desired || sameVPN(old, next) {
		return c.saveProfiles(next)
	}
	if c.switching != nil || c.retired.count > 0 {
		return errors.New("wait for the current VPN switch to finish")
	}
	c.pendingSelection = nil
	c.switchError, c.switchTiming = "", nil
	if c.pid() == 0 || c.runningProfile == "" {
		// No confirmed route is serving LAN. Use the ordinary start/recovery path.
		if err := c.saveProfiles(next); err != nil {
			return err
		}
		c.restartPending = true
		return c.attemptStart(time.Now())
	}
	ctx, cancel := context.WithCancel(context.Background())
	sw := &vpnSwitch{child: c.child, next: next, cancel: cancel, result: make(chan switchPreparation, 1)}
	profiles := []Profile{next.Entries[next.Active]}
	if next.ActiveChain != "" {
		sw.chain = newChainRun(next)
		profiles = sw.chain.profiles
	}
	sw.handlers = vpnHandlers{bank: 1 - c.handlers.bank, count: len(profiles)}
	c.cancelHealthCheck()
	c.switchTiming = &vpnSwitchTiming{StartedAt: time.Now()}
	c.switching = sw
	x := xrayControl{c.xray, c.run}
	go func() {
		defer cancel()
		sw.result <- x.prepareVPN(ctx, sw.handlers, profiles)
	}()
	return nil
}

var probeSwitchHTTPS = checkHTTPS

func (x xrayControl) prepareVPN(ctx context.Context, h vpnHandlers, profiles []Profile) switchPreparation {
	inbounds, outbounds := h.configs(x.run, profiles)
	// Each local API mutation is bounded independently. Let an in-flight
	// mutation finish before Stop tears down the owning Xray instance.
	steps := []struct {
		command, key, failure string
		handlers              []xrayObject
	}{
		{"ado", "outbounds", "cannot prepare VPN outbounds", outbounds},
		{"adi", "inbounds", "cannot prepare private VPN probes", inbounds},
	}
	for _, step := range steps {
		if ctx.Err() != nil {
			return switchPreparation{err: ctx.Err()}
		}
		config, _ := json.Marshal(xrayObject{step.key: step.handlers})
		callCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, err := x.call(callCtx, config, step.command, "stdin:")
		cancel()
		if err != nil {
			return switchPreparation{err: xrayAPIError(step.failure, err)}
		}
	}
	if ctx.Err() != nil {
		return switchPreparation{err: ctx.Err()}
	}
	callCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	err := x.addRules(callCtx, h.probeRules(), true)
	cancel()
	if err != nil {
		return switchPreparation{err: err}
	}
	callCtx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	_, err = x.call(callCtx, nil, "statsquery", "-pattern", "outbound>>>"+h.prefix(), "-reset")
	cancel()
	if err != nil {
		return switchPreparation{err: xrayAPIError("cannot reset candidate VPN statistics", err)}
	}

	// Check concurrently so a chain with many unreachable endpoints still
	// has a single health deadline. Consume results in configured order.
	probeCtx, stop := context.WithTimeout(ctx, healthTimeout)
	defer stop()
	results := make([]chan vpnProbe, len(profiles))
	for i := range results {
		results[i] = make(chan vpnProbe, 1)
		go func(result chan<- vpnProbe, socket string) {
			start := time.Now()
			outcome := probeSwitchHTTPS(probeCtx, socket, healthURL, healthRoots())
			now := time.Now()
			result <- vpnProbe{now.UTC(), max(1, now.Sub(start).Milliseconds()), outcome}
		}(results[i], h.socket(x.run, i))
	}
	prepared := switchPreparation{index: -1}
	for i, result := range results {
		probe := <-result
		prepared.probes = append(prepared.probes, probe)
		if probe.healthy() && ctx.Err() == nil {
			prepared.index = i
			stop()
			for _, pending := range results[i+1:] {
				prepared.probes = append(prepared.probes, <-pending)
			}
			break
		}
	}
	if prepared.index == -1 {
		prepared.err = errors.New("VPN switch failed: no target VPN channel passed the health check")
	}
	return prepared
}

func (c *controller) finishSwitch(sw *vpnSwitch, prepared switchPreparation) {
	defer func() {
		c.switchTiming.mark(time.Now(), &c.switchTiming.FinishedAt, &c.switchTiming.FinishedMS)
		c.switching = nil
	}()
	x := xrayControl{c.xray, c.run}
	oldActive := 0
	if c.chain != nil {
		oldActive = c.chain.active
	}
	if sw.child != c.child || !sw.child.running() {
		c.switchError = "VPN switch cancelled: Xray exited during preparation"
		return
	}
	c.switchTiming.mark(time.Now(), &c.switchTiming.PreparedAt, &c.switchTiming.PreparedMS)
	names := []string{sw.next.Active}
	if sw.chain != nil {
		names = sw.chain.names
	}
	checked := len(prepared.probes)
	if prepared.index >= 0 && prepared.err == nil {
		checked = prepared.index + 1
	}
	for i, probe := range prepared.probes {
		c.switchTiming.Candidates = append(c.switchTiming.Candidates,
			candidateCheck{names[i], probe.at, probe.ms, probe.outcome})
		if i < checked {
			c.countCheck(names[i], probe.healthy(), probe.ms)
		}
	}
	err := prepared.err
	if c.report().State != "running" && err == nil {
		err = errors.New("VPN switch cancelled: LAN protection or the running route changed")
	}
	retired := sw.handlers
	if err == nil {
		err = x.applyRoute(sw.handlers.rules(prepared.index))
		cutover := time.Now()
		if err == nil {
			err = c.saveProfiles(sw.next)
		}
		if err == nil {
			c.switchTiming.mark(cutover, &c.switchTiming.CutoverAt, &c.switchTiming.CutoverMS)
			retired = c.handlers
			c.handlers, c.chain = sw.handlers, sw.chain
			c.runningProfile = sw.next.Active
			if chain := sw.chain; chain != nil {
				for i, probe := range prepared.probes[:checked] {
					c.recordHealth(probe.at, i, "candidate", probe.healthy())
					if probe.healthy() {
						chain.latencyMS[i] = probe.ms
					}
				}
				chain.activate(cutover, prepared.index, "")
				chain.applied = prepared.index
				c.runningProfile = chain.names[prepared.index]
				c.recordFailover(cutover, c.runningProfile, "started", nil)
			}
			c.stats = trafficState{}
		} else if restoreErr := x.applyRoute(c.handlers.rules(oldActive)); restoreErr != nil {
			c.switchError = errorText(err)
			c.switching = nil // result already consumed
			c.resetChain()
			c.restartPending = true
			c.scheduleRetry(time.Now(), errors.Join(errors.New("VPN switch rollback could not be verified"), c.stop(false)))
			return
		}
	}
	c.switchError = errorText(err)
	c.retired = retired
	c.cleanupSwitch()
}

func (c *controller) cleanupSwitch() bool {
	if c.retired.count == 0 || c.pid() == 0 {
		return false
	}
	x := xrayControl{c.xray, c.run}
	if err := x.removeVPN(c.retired); err != nil {
		if c.switchTiming != nil {
			c.switchTiming.CleanupErr = errorText(err)
		}
		if c.switchError == "" {
			c.switchError = "VPN switch completed; retrying cleanup of unused Xray handlers"
		}
		return true
	}
	c.retired = vpnHandlers{}
	if c.switchTiming != nil && c.switchTiming.CutoverAt != nil {
		c.switchError = ""
	}
	return true
}

func (c *controller) cancelSwitch() {
	if sw := c.switching; sw != nil {
		sw.cancel()
		<-sw.result
		c.switching = nil
		c.switchTiming.mark(time.Now(), &c.switchTiming.FinishedAt, &c.switchTiming.FinishedMS)
		c.switchError = "VPN switch cancelled"
	}
}
