package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	healthInterval = 15 * time.Second
	healthTimeout  = 5 * time.Second
	failureLimit   = 3
	recoveryLimit  = 2
	eventLimit     = 24

	healthURL = "https://www.gstatic.com/generate_204"
)

func validChainName(name string) bool {
	return strings.TrimSpace(name) == name && name != "" && utf8.RuneCountInString(name) <= 128 && strings.IndexFunc(name, unicode.IsControl) < 0
}

func (p Profiles) validateChain(name string, members []string) error {
	if !validChainName(name) {
		return errors.New("chain name must contain 1..128 printable characters")
	}
	if len(members) == 0 || len(members) > len(p.Entries) {
		return errors.New("chain must contain one or more distinct VPN profiles")
	}
	seen := make(map[string]bool)
	for _, member := range members {
		if _, ok := p.Entries[member]; !ok || seen[member] {
			return errors.New("chain contains a missing or repeated VPN profile")
		}
		seen[member] = true
	}
	return nil
}

func (c *controller) saveChain(data []byte) error {
	var req struct {
		Name         string   `json:"name"`
		Profiles     []string `json:"profiles"`
		CreateOnly   bool     `json:"create_only,omitempty"`
		OriginalName string   `json:"original_name,omitempty"`
	}
	if err := decode(data, &req); err != nil {
		return err
	}
	p, err := c.profiles()
	if err != nil {
		return err
	}
	if err := p.validateChain(req.Name, req.Profiles); err != nil {
		return err
	}
	if p.Chains == nil {
		p.Chains = make(map[string][]string)
	}
	if req.CreateOnly && p.Chains[req.Name] != nil {
		return errors.New("VPN chain already exists")
	}
	if req.OriginalName != "" && req.OriginalName != req.Name {
		if p.Chains[req.OriginalName] == nil || p.Chains[req.Name] != nil {
			return errors.New("original chain missing or new name already exists")
		}
		delete(p.Chains, req.OriginalName)
		if p.ActiveChain == req.OriginalName {
			p.ActiveChain = req.Name
		}

	}
	if p.Chains[req.Name] == nil && len(p.Chains) >= 32 {
		return errors.New("VPN chain store is full")
	}
	p.Chains[req.Name] = req.Profiles
	return c.applyProfiles(p)
}

type failoverEvent struct {
	Time       time.Time  `json:"time"`
	Chain      string     `json:"chain"`
	Profile    string     `json:"profile,omitempty"`
	Reason     string     `json:"reason"`
	PreparedAt *time.Time `json:"prepared_at,omitempty"`
}

func (c *controller) recordFailover(now time.Time, profile, reason string, preparedAt *time.Time) {
	if len(c.failoverEvents) == eventLimit {
		copy(c.failoverEvents, c.failoverEvents[1:])
		c.failoverEvents = c.failoverEvents[:eventLimit-1]
	}
	c.failoverEvents = append(c.failoverEvents, failoverEvent{now.UTC(), c.chain.name, profile, reason, preparedAt})
}

// chainRun is a snapshot of the selection when the Gateway starts. active is
// the profile approved for traffic, or -1 while searching behind both guards.
type chainRun struct {
	name                 string
	names                []string
	profiles             []Profile
	active               int
	applied              int
	lost                 int
	failures             int
	successes            []int
	results              []string
	checked              []time.Time
	probeKinds           []string
	prepared             []time.Time
	cursor               int
	left                 int
	priorityDue          bool
	waitingStandby       bool
	exhausted            bool
	nextAt               time.Time
	transition           string
	transitionPreparedAt *time.Time
	latencyMS            []int64
}

func newChainRun(p Profiles) *chainRun {
	names := p.Chains[p.ActiveChain]
	chain := &chainRun{name: p.ActiveChain, names: slices.Clone(names), successes: make([]int, len(names))}
	for _, name := range names {
		chain.profiles = append(chain.profiles, p.Entries[name])
	}
	chain.resetHealth()
	return chain
}

func (chain *chainRun) resetHealth() {
	// A new process always starts blocked and must pass fresh checks.
	*chain = chainRun{name: chain.name, names: chain.names, profiles: chain.profiles,
		active: -1, applied: -1, lost: -1, left: len(chain.names), successes: chain.successes}
	clear(chain.successes)
	chain.results = make([]string, len(chain.names))
	chain.checked = make([]time.Time, len(chain.names))
	chain.probeKinds = make([]string, len(chain.names))
	chain.latencyMS = make([]int64, len(chain.names))

	chain.prepared = make([]time.Time, len(chain.names))
}

func (chain *chainRun) nextProbe(now time.Time) (index int, traffic, ready bool) {
	if chain.active >= 0 && chain.priorityDue {
		chain.priorityDue = false
		index = chain.cursor
		chain.cursor = (index + 1) % chain.active
		return index, false, true
	}
	if now.Before(chain.nextAt) {
		return 0, false, false
	}
	if chain.active >= 0 {
		chain.nextAt = now.Add(healthInterval)
		return chain.active, true, true
	}
	if chain.left == 0 {
		chain.cursor, chain.left = 0, len(chain.names)
	}
	index = chain.cursor
	chain.cursor = (index + 1) % len(chain.names)
	chain.left--
	return index, false, true
}

func (chain *chainRun) activate(now time.Time, index int, reason string) {
	chain.active, chain.lost, chain.failures, chain.cursor = index, -1, 0, 0
	chain.priorityDue, chain.exhausted, chain.waitingStandby = false, false, false
	chain.nextAt, chain.transition = now.Add(healthInterval), reason
	chain.transitionPreparedAt = nil
	clear(chain.successes)
}

// applyProbe updates the chain and reports whether the LAN route must change.
func (c *controller) applyProbe(now time.Time, index int, traffic, healthy bool) bool {
	chain := c.chain
	if traffic {
		if healthy {
			chain.failures = 0
			c.cancelAux(true)
			clear(chain.prepared)
		} else {
			chain.failures++
		}
		if chain.failures < failureLimit {
			chain.priorityDue = chain.active > 0
			return false
		}
		// The active result can arrive before the monitor tick that collects
		// standby results. Consume completed checks before clearing the cache.
		c.collectAux()
		c.recordFailover(now, chain.names[index], "profile_failed", nil)
		chain.active, chain.lost, chain.nextAt = -1, index, now
		chain.cursor, chain.left = (index+1)%len(chain.names), len(chain.names)-1
		clear(chain.successes)
		c.resolveStandby(now, false)
		if chain.active < 0 && chain.left == 0 {
			c.exhaustChain(now)
		}
		return true
	}
	if chain.active >= 0 {
		if !healthy {
			chain.successes[index] = 0
			return false
		}
		chain.successes[index]++
		if chain.successes[index] < recoveryLimit {
			return false
		}
		chain.activate(now, index, "failback")
		return true
	}
	if healthy {
		reason := "started"
		switch {
		case chain.exhausted:
			reason = "restored"
		case chain.lost >= 0 || index > 0:
			reason = "failover"
		}
		chain.activate(now, index, reason)
		return true
	}
	if chain.left == 0 {
		c.exhaustChain(now)
	}
	return false
}

// resolveStandby uses completed checks without waiting on the controller loop.
// If no result is ready at the threshold, the existing probe deadlines bound
// the wait. During that wait a pending higher-priority reserve goes first.
func (c *controller) resolveStandby(now time.Time, waitForPriority bool) {
	chain := c.chain
	pending := false
	for i := chain.lost + 1; i < len(chain.names); i++ {
		check := c.auxHealth[i]
		prepared := chain.prepared[i]
		switch {
		case !prepared.IsZero() && !now.Before(prepared) && now.Sub(prepared) <= healthInterval:
			chain.activate(now, i, "failover")
			preparedAt := prepared.UTC()
			chain.transitionPreparedAt = &preparedAt
			c.cancelAux(true)
			clear(chain.prepared)
			return
		case check != nil && !check.manual, prepared.After(now):
			pending = true
			if waitForPriority {
				return
			}
		}
	}
	chain.waitingStandby = pending
	if !pending {
		clear(chain.prepared)
	}
}

func (c *controller) exhaustChain(now time.Time) {
	if !c.chain.exhausted {
		c.recordFailover(now, "", "exhausted", nil)
		c.chain.exhausted = true
	}
	c.chain.nextAt = now.Add(healthInterval)
}

type healthCheck struct {
	index      int
	active     bool
	background bool
	manual     bool
	child      *child
	cancel     context.CancelFunc
	result     chan bool
	latencyMS  int64
	finishedAt time.Time
}

var probeChainHTTPS = probeHTTPS

func (c *controller) cancelAux(preparationOnly bool) {
	for i, check := range c.auxHealth {
		if !preparationOnly || !check.manual {
			check.cancel()
			delete(c.auxHealth, i)
		}
	}
}

func (c *controller) cancelHealthCheck() {
	c.cancelAux(false)
	if c.health != nil {
		c.health.cancel()
		c.health = nil
	}
}

func (c *controller) resetChain() {
	c.cancelHealthCheck()
	c.chain = nil
}

func (c *controller) startHealthCheck(now time.Time) bool {
	if c.switching != nil || c.health != nil || !c.desired || c.suspended || c.guardPending || c.chain == nil ||
		c.waitingNetwork || !c.retryAt.IsZero() || c.pid() == 0 {
		return false
	}
	if c.chain.waitingStandby {
		c.resolveStandby(now, true)
		if c.chain.active >= 0 {
			_ = c.attemptStart(now)
			return true
		}
		if c.chain.waitingStandby {
			return false
		}
	}
	index, active, ready := c.chain.nextProbe(now)
	if !ready {
		return false
	}
	if check := c.auxHealth[index]; check != nil {
		check.cancel()
		delete(c.auxHealth, index)
	}
	socket := c.handlers.socket(c.run, index)
	ctx, cancel := context.WithTimeout(context.Background(), healthTimeout)
	check := &healthCheck{index: index, active: active, child: c.child, cancel: cancel, result: make(chan bool, 1)}
	c.health = check
	if active && c.chain.failures > 0 {
		c.prepareStandby(index)
	}
	probe := probeChainHTTPS
	go func() {
		defer cancel()
		started := time.Now()
		healthy := probe(ctx, socket, healthURL, healthRoots())
		check.latencyMS = max(1, time.Since(started).Milliseconds())
		check.result <- healthy
	}()
	return false
}

func (c *controller) finishHealthCheck(now time.Time, check *healthCheck, healthy bool) bool {
	if check == nil || c.health != check || c.switching != nil || c.chain == nil || !c.desired || c.suspended {
		return false
	}
	check.cancel()
	c.health = nil
	if c.waitingNetwork || !c.retryAt.IsZero() || check.child != c.child || !check.child.running() {
		return false
	}
	kind := "candidate"
	if check.active {
		kind = "active"
	}
	c.recordHealth(now, check.index, kind, healthy)
	if healthy {
		c.chain.latencyMS[check.index] = check.latencyMS
	} else {
		c.chain.latencyMS[check.index] = 0
	}
	c.countCheck(c.chain.names[check.index], healthy, check.latencyMS)

	changed := c.applyProbe(now, check.index, check.active, healthy)
	if check.active && !healthy && c.chain.active >= 0 && c.chain.failures == 1 {
		c.prepareStandby(check.index)
	}
	if changed {
		_ = c.attemptStart(now)
		return true
	}
	return true
}

func (c *controller) prepareStandby(active int) {
	for i := active + 1; i < len(c.chain.names); i++ {
		c.startAux(i, false)
	}
}

var healthRoots = sync.OnceValue(func() *x509.CertPool {
	if runtime.GOOS != "android" {
		return nil
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	const dir = "/apex/com.android.conscrypt/cacerts"
	files, _ := os.ReadDir(dir)
	for _, file := range files {
		if pem, err := os.ReadFile(filepath.Join(dir, file.Name())); err == nil {
			roots.AppendCertsFromPEM(pem)
		}
	}
	return roots
})

func probeHTTPS(ctx context.Context, socket, target string, roots *x509.CertPool) bool {
	return checkHTTPS(ctx, socket, target, roots) == "available"
}

// Report fixed categories only. Proxy errors can contain endpoint information.
func checkHTTPS(ctx context.Context, socket, target string, roots *x509.CertPool) string {
	dialer := net.Dialer{}
	transport := &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "localhost"}),
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			for {
				conn, err := dialer.DialContext(ctx, "unix", socket)
				if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ECONNREFUSED) {
					return conn, err
				}
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(50 * time.Millisecond):
				}
			}
		},
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "invalid request"
	}
	response, err := client.Do(req)
	if err != nil {
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			return "cancelled"
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			return "deadline exceeded"
		default:
			return "proxy or TLS error"
		}
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Sprintf("unexpected HTTP %d", response.StatusCode)
	}
	return "available"
}

func (c *controller) recordHealth(now time.Time, index int, kind string, healthy bool) {
	c.chain.checked[index] = now.UTC()
	c.chain.probeKinds[index] = kind
	if healthy {
		c.chain.results[index] = "available"
	} else {
		c.chain.results[index] = "unavailable"
	}
}

func (c *controller) startAux(index int, manual bool) {
	if c.auxHealth == nil {
		c.auxHealth = make(map[int]*healthCheck)
	}
	if c.auxHealth[index] != nil || (c.health != nil && c.health.index == index) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), healthTimeout)
	check := &healthCheck{index: index, manual: manual, child: c.child, cancel: cancel, result: make(chan bool, 1)}
	c.auxHealth[index] = check
	socket := c.handlers.socket(c.run, index)
	probe := probeChainHTTPS
	go func() {
		defer cancel()
		started := time.Now()
		healthy := probe(ctx, socket, healthURL, healthRoots())
		check.finishedAt = time.Now()
		check.latencyMS = max(1, check.finishedAt.Sub(started).Milliseconds())
		check.result <- healthy
	}()
}

func (c *controller) collectAux() bool {
	changed := false
	for i, check := range c.auxHealth {
		select {
		case healthy := <-check.result:
			delete(c.auxHealth, i)
			check.cancel()
			if c.chain == nil || check.child != c.child || !check.child.running() || c.waitingNetwork {
				continue
			}
			kind := "standby"
			if check.manual {
				kind = "manual"
			}
			c.recordHealth(check.finishedAt, i, kind, healthy)
			if healthy {
				c.chain.latencyMS[i] = check.latencyMS
			} else {
				c.chain.latencyMS[i] = 0
			}
			c.countCheck(c.chain.names[i], healthy, check.latencyMS)

			active := c.chain.active
			if c.chain.waitingStandby {
				active = c.chain.lost
			}
			if !check.manual && c.chain.failures > 0 && i > active {
				if healthy {
					c.chain.prepared[i] = check.finishedAt
				} else {
					c.chain.prepared[i] = time.Time{}
				}
			}
			changed = true
		default:
		}
	}
	return changed
}

func (c *controller) manualProbe(data []byte) error {
	var req struct {
		Name string `json:"name"`
	}
	if err := decode(data, &req); err != nil {
		return err
	}
	if c.chain == nil || c.pid() == 0 || c.waitingNetwork || !c.desired {
		return errors.New("Start a chain containing this profile to check it")
	}
	i := slices.Index(c.chain.names, req.Name)
	if i < 0 {
		return errors.New("Profile is outside the running chain")
	}
	c.startAux(i, true)
	return nil
}
