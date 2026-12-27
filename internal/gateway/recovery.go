package gateway

import (
	"errors"
	"io/fs"
	"path/filepath"
	"reflect"
	"time"
)

const monitorInterval = 7 * time.Second

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func desiredAt(home string) (bool, error) {
	var desired bool
	err := readPrivate(filepath.Join(home, "intent.json"), &desired)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errors.New("cannot read the private Gateway intent")
	}
	return desired, nil
}

func (c *controller) setDesired(desired bool) error {
	if desired {
		profiles, err := c.profiles()
		if err != nil {
			return err
		}
		if profiles.Active == "" {
			return errors.New("import and select a VPN profile")
		}
	}
	// Cancel retries on Stop even if persisting the change fails.
	if !desired {
		c.desired = false
		c.restartPending = false
		c.pendingSelection = nil
		c.switchError = ""
		c.clearRetry()
	}
	if err := writePrivate(filepath.Join(c.home, "intent.json"), desired); err != nil {
		return errors.New("cannot persist the Gateway intent")
	}
	c.desired = desired
	c.intentError = ""
	c.clearRetry()
	if desired {
		c.guardPending = true
	}
	return nil
}

func (c *controller) clearRetry() {
	c.waitingNetwork = false
	c.retryAt = time.Time{}
	c.backoff = 0
	c.failure = ""
}

func (c *controller) scheduleRetry(now time.Time, err error) {
	c.failure = err.Error()
	if c.backoff == 0 {
		c.backoff = 2 * time.Second
	} else {
		c.backoff = min(c.backoff*2, 30*time.Second)
	}
	c.retryAt = now.Add(c.backoff)
	c.logDiagnostic("error", "recovery.retry_scheduled",
		"Retry scheduled at "+c.retryAt.UTC().Format(time.RFC3339)+" after "+c.backoff.String()+": "+c.failure,
		c.recoveryAttempts, "retry_wait", nil)
}

// quiesceCapture retains both FORWARD guards and the routing ownership record.
// If capture cannot be removed safely, stop only our own child.
func (c *controller) quiesceCapture(p *plan) error {
	if p == nil {
		return c.child.stop(3 * time.Second)
	}
	if err := p.firewall()[3].apply(true, false); err != nil {
		return errors.Join(err, c.child.stop(3*time.Second))
	}
	return nil
}

func (c *controller) reconcileLAN(s Settings) (plan, error) {
	var p plan
	recordObservation := func(event, stage, prefix string) (plan, error) {
		observed, snapshot, observeErr := observeDetailed(s.LAN)
		c.lastNetworkDiagnostic = time.Now()
		c.lastNetworkError = errorText(observeErr)
		level, message := "info", "LAN observation passed"
		if observeErr != nil {
			level, message = "error", observeErr.Error()
		}
		if prefix != "" {
			level = "error"
			message = prefix + "; " + message
		}
		captureNetworkDiagnostics(&snapshot)
		c.logDiagnostic(level, event, message, c.recoveryAttempts, stage, &snapshot)
		return observed, observeErr
	}
	saved, err := c.network()
	if err != nil {
		_, observeErr := recordObservation("network.observe_ownership_error", "lan_ownership", "LAN ownership record failed: "+err.Error())
		return p, errors.Join(err, observeErr, c.quiesceCapture(nil))
	}
	if saved != nil {
		if err := guards(*saved); err != nil {
			_, observeErr := recordObservation("network.observe_guard_error", "lan_guards", "Existing LAN guard repair failed: "+err.Error())
			return p, errors.Join(err, observeErr, c.quiesceCapture(saved))
		}
	}
	p, observeErr := recordObservation("network.observe", "lan_observation", "")
	return c.reconcileObserved(p, saved, observeErr)
}

func (c *controller) reconcileObserved(p plan, saved *plan, err error) (plan, error) {
	c.waitingNetwork = err != nil
	if err != nil {
		return p, errors.Join(err, c.quiesceCapture(saved))
	}
	if p.Port == apiPort {
		return p, errors.Join(errReservedPort, c.quiesceCapture(saved))
	}
	changed := saved != nil && !reflect.DeepEqual(*saved, p)
	if changed {
		if err := c.quiesceCapture(saved); err != nil {
			return p, err
		}
		if err := canMovePlan(*saved, p); err != nil {
			return p, err
		}
	}
	if err := c.inspectPlan(p, saved != nil, c.pid()); err != nil {
		return p, errors.Join(err, c.quiesceCapture(saved))
	}
	if changed || saved == nil {
		if err := writePrivate(filepath.Join(c.run, "lan.json"), savedPlan{schema, c.boot, p}); err != nil {
			return p, errors.New("cannot save LAN ownership")
		}
		if saved == nil {
			if err := guards(p); err != nil {
				return p, err
			}
		}
	}
	return p, nil
}

func canMovePlan(old, next plan) error {
	// Both guards, the listener guard and policy routes must still describe
	// the same resources. Capture has already been removed from the old plan.
	if old.Interface != next.Interface || old.Port != next.Port {
		return errors.New("LAN interface or listener port changed; remove the client routes and use cleanup")
	}
	return nil
}

func (c *controller) attemptStart(now time.Time) error {
	c.recoveryAttempts++
	attempt := c.recoveryAttempts
	c.logDiagnostic("info", "recovery.attempt", "Automatic start attempt", attempt, "begin", nil)
	if c.pid() == 0 {
		c.cancelSwitch()
	}
	var err error
	if c.restartPending {
		c.resetChain()
		err = c.stop(false)
		c.restartPending = err != nil
	}
	if err == nil {
		err = c.start()
	}
	if err != nil {
		c.logDiagnostic("error", "recovery.attempt_failed", err.Error(), attempt, "start", nil)
		c.scheduleRetry(now, err)
	} else {
		c.logDiagnostic("info", "recovery.attempt_succeeded", "Start procedure completed without an error", attempt, "ready", nil)
		c.guardPending = false
		c.retryAt = time.Time{}
		c.failure = ""
		c.waitingNetwork = false
		if chain := c.chain; chain != nil && chain.transition != "" {
			c.recordFailover(now, chain.names[chain.active], chain.transition, chain.transitionPreparedAt)
			chain.transition = ""
			chain.transitionPreparedAt = nil
		}
	}
	return err
}

func (c *controller) maintainStoppedGuards(previous status) bool {
	if previous.GuardIPv4 && previous.GuardIPv6 {
		return false
	}
	// Cleanup removes the ownership record and cancels pending installation.
	if !c.guardPending && previous.LAN == nil {
		return false
	}
	p, err := c.network()
	if err == nil {
		if p != nil {
			err = guards(*p)
		} else if c.guardPending {
			var s Settings
			if s, err = c.settings(); err == nil {
				_, err = c.reconcileLAN(s)
			}
		}
	}
	c.failure = errorText(err)
	if err == nil {
		c.guardPending = false
		c.waitingNetwork = false
	}
	return true
}

// maintain runs on the same OS thread as CLI and HTTP commands. Chain probes
// run separately from LAN and process recovery.
func (c *controller) maintain(now time.Time, sample bool, previous status) bool {
	if c.suspended {
		return false
	}
	if !c.desired {
		return sample && c.maintainStoppedGuards(previous)
	}
	if c.hilCleanupFailed {
		failure := c.failure
		changed := sample && c.maintainStoppedGuards(previous)
		c.failure = failure
		return changed
	}
	if c.pid() != 0 && now.Sub(c.startedAt) >= time.Minute && c.retryAt.IsZero() {
		c.backoff = 0
	}
	if !c.retryAt.IsZero() {
		if !now.Before(c.retryAt) {
			_ = c.attemptStart(now)
			return true
		} else if sample {
			// Keep guards in place even when Xray retries are backed off.
			if p, err := c.network(); err == nil && p != nil {
				if err := guards(*p); err != nil {
					c.failure = errorText(errors.Join(err, c.quiesceCapture(p)))
					c.logDiagnostic("error", "network.guard_repair_failed", c.failure, c.recoveryAttempts, "retry_wait", nil)
				}
			}
			// Observe Android's actual LAN state during long retry periods.
			// This is diagnostic only: it does not change retry timing or plans.
			if c.lastNetworkDiagnostic.IsZero() || now.Sub(c.lastNetworkDiagnostic) >= 30*time.Second {
				c.lastNetworkDiagnostic = now
				settings, settingsErr := c.settings()
				if settingsErr != nil {
					c.logDiagnostic("error", "network.monitor_failed", settingsErr.Error(), c.recoveryAttempts, "retry_wait", nil)
				} else {
					_, snapshot, observeErr := observeDetailed(settings.LAN)
					level, message := "info", "LAN observation passed while waiting for retry"
					if observeErr != nil {
						level, message = "error", observeErr.Error()
					}
					captureNetworkDiagnostics(&snapshot)
					c.logDiagnostic(level, "network.monitor", message, c.recoveryAttempts, "retry_wait", &snapshot)
				}
			}
		}
		return false
	}
	if c.pid() == 0 {
		if c.child != nil {
			c.scheduleRetry(now, errors.New(c.child.exitMessage()))
		} else {
			_ = c.attemptStart(now)
		}
		return false
	}
	if !sample {
		return false
	}
	s, err := c.settings()
	if err != nil {
		p, _ := c.network()
		c.scheduleRetry(now, errors.Join(err, c.quiesceCapture(p)))
		return true
	}
	saved, err := c.network()
	if err != nil {
		c.scheduleRetry(now, errors.Join(err, c.quiesceCapture(nil)))
		return true
	}
	current, snapshot, err := observeDetailed(s.LAN)
	networkError := errorText(err)
	if c.lastNetworkDiagnostic.IsZero() || now.Sub(c.lastNetworkDiagnostic) >= 30*time.Second || networkError != c.lastNetworkError {
		c.lastNetworkDiagnostic = now
		c.lastNetworkError = networkError
		level, message := "info", "Periodic LAN observation"
		if err != nil {
			level, message = "error", err.Error()
		}
		captureNetworkDiagnostics(&snapshot)
		c.logDiagnostic(level, "network.monitor", message, c.recoveryAttempts, "running", &snapshot)
	}
	wantCapture := c.chain == nil || c.chain.active >= 0
	if err == nil && saved != nil && reflect.DeepEqual(current, *saved) &&
		previous.PID != 0 && previous.GuardIPv4 && previous.GuardIPv6 && previous.Capture == wantCapture &&
		previous.ListenerGuard && previous.PolicyRouting && previous.Listeners && current.verifyRoute() == nil {
		// A live selection applied by Restart keeps the existing guards and
		// bypasses attemptStart, which normally clears this flag.
		c.guardPending = false
		return false
	}
	_ = c.attemptStart(now)
	return true
}
