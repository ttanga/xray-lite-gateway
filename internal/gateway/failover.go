package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"
)

const (
	healthInterval = 15 * time.Second
	healthTimeout  = 5 * time.Second
	failureLimit   = 3
	recoveryLimit  = 2
	eventLimit     = 24

	healthURL           = "https://www.gstatic.com/generate_204"
	trafficHealthSocket = "traffic-health.sock"
	probeHealthSocket   = "candidate-health.sock"
)

func (p Profiles) validateChain(name string, members []string) error {
	if !namePattern.MatchString(name) {
		return errors.New("chain name must contain 1..64 ASCII letters, digits, dashes or underscores")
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
		Name     string   `json:"name"`
		Profiles []string `json:"profiles"`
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
	if p.Chains[req.Name] == nil && len(p.Chains) >= 32 {
		return errors.New("VPN chain store is full")
	}
	p.Chains[req.Name] = req.Profiles
	return c.saveProfiles(p)
}

type failoverEvent struct {
	Time    time.Time `json:"time"`
	Chain   string    `json:"chain"`
	Profile string    `json:"profile,omitempty"`
	Reason  string    `json:"reason"`
}

func (c *controller) recordFailover(now time.Time, profile, reason string) {
	if len(c.failoverEvents) == eventLimit {
		copy(c.failoverEvents, c.failoverEvents[1:])
		c.failoverEvents = c.failoverEvents[:eventLimit-1]
	}
	c.failoverEvents = append(c.failoverEvents, failoverEvent{now.UTC(), c.chain.name, profile, reason})
}

// chainRun is a snapshot of the selection when the Gateway starts. active is
// the profile approved for traffic, or -1 while searching behind both guards.
type chainRun struct {
	name        string
	names       []string
	profiles    []Profile
	active      int
	lost        int
	failures    int
	successes   []int
	cursor      int
	left        int
	priorityDue bool
	exhausted   bool
	stopTraffic bool
	nextAt      time.Time
	transition  string
}

func newChainRun(p Profiles) *chainRun {
	names := p.Chains[p.ActiveChain]
	chain := &chainRun{name: p.ActiveChain, names: slices.Clone(names), active: -1, lost: -1,
		left: len(names), successes: make([]int, len(names)), stopTraffic: true}
	for _, name := range names {
		chain.profiles = append(chain.profiles, p.Entries[name])
	}
	return chain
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
	chain.priorityDue, chain.exhausted = false, false
	chain.nextAt, chain.transition = now.Add(healthInterval), reason
	clear(chain.successes)
}

// applyProbe updates the chain and reports whether the LAN route must change.
func (c *controller) applyProbe(now time.Time, index int, traffic, healthy bool) bool {
	chain := c.chain
	if traffic {
		if healthy {
			chain.failures = 0
		} else {
			chain.failures++
		}
		if chain.failures < failureLimit {
			chain.priorityDue = chain.active > 0
			return false
		}
		c.recordFailover(now, chain.names[index], "profile_failed")
		chain.active, chain.lost, chain.nextAt = -1, index, now
		chain.stopTraffic = true
		chain.cursor, chain.left = (index+1)%len(chain.names), len(chain.names)-1
		clear(chain.successes)
		if chain.left == 0 {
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
		chain.stopTraffic = true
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

func (c *controller) exhaustChain(now time.Time) {
	if !c.chain.exhausted {
		c.recordFailover(now, "", "exhausted")
		c.chain.exhausted = true
	}
	c.chain.nextAt = now.Add(healthInterval)
}

type healthCheck struct {
	index   int
	active  bool
	traffic *child
	cancel  context.CancelFunc
	result  chan bool
}

func (c *controller) startXray(config []byte, socket string) (*child, error) {
	// The Controller holds its process lock and only reuses this role's socket
	// after its old child is gone. SIGKILL can leave a filesystem socket behind.
	if socket != "" {
		info, err := os.Lstat(socket)
		switch {
		case err == nil && info.Mode()&os.ModeSocket != 0:
			if err := os.Remove(socket); err != nil {
				return nil, errors.New("cannot remove stale Xray health socket")
			}
		case !errors.Is(err, fs.ErrNotExist):
			return nil, errors.New("unsafe Xray health socket")
		}
	}
	child, err := startChild(xrayCommand(context.Background(), c.xray, config, "run", "-config", "stdin:"))
	if err != nil {
		return nil, errors.New("cannot start Xray")
	}
	return child, nil
}

func (c *controller) probePID() int {
	if c.probeChild.running() {
		return c.probeChild.process.Pid
	}
	return 0
}

func (c *controller) stopProbe() error {
	if err := c.probeChild.stop(time.Second); err != nil {
		return err
	}
	c.probeChild = nil
	return nil
}

func (c *controller) resetChain() error {
	c.chain = nil
	if c.health != nil {
		c.health.cancel()
		c.health = nil
	}
	return c.stopProbe()
}

func (c *controller) startHealthCheck(now time.Time) bool {
	if c.health != nil {
		return false
	}
	if c.probeChild != nil && c.stopProbe() != nil {
		return false
	}
	if !c.desired || c.suspended || c.guardPending || c.chain == nil ||
		c.waitingNetwork || !c.retryAt.IsZero() || (c.chain.active >= 0 && c.pid() == 0) {
		return false
	}
	index, active, ready := c.chain.nextProbe(now)
	if !ready {
		return false
	}
	socket := filepath.Join(c.run, trafficHealthSocket)
	if !active {
		socket = filepath.Join(c.run, probeHealthSocket)
		cfg := renderXrayWithProbe(c.chain.profiles[index], 0, socket)
		var err error
		if private(c.xray, 0700) == nil {
			c.probeChild, err = c.startXray(cfg, socket)
		}
		if err != nil || c.probeChild == nil {
			exhausted := c.chain.exhausted
			c.applyProbe(now, index, false, false)
			return !exhausted && c.chain.exhausted
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), healthTimeout)
	check := &healthCheck{index: index, active: active, traffic: c.child, cancel: cancel, result: make(chan bool, 1)}
	c.health = check
	go func() {
		defer cancel()
		check.result <- probeHTTPS(ctx, socket, healthURL, healthRoots())
	}()
	return false
}

func (c *controller) finishHealthCheck(now time.Time, check *healthCheck, healthy bool) bool {
	if check == nil || c.health != check || c.chain == nil || !c.desired || c.suspended {
		return false
	}
	check.cancel()
	c.health = nil
	if c.stopProbe() != nil || c.waitingNetwork || !c.retryAt.IsZero() ||
		check.traffic != c.child || (check.traffic != nil && !check.traffic.running()) {
		return false
	}
	exhausted := c.chain.exhausted
	if c.applyProbe(now, check.index, check.active, healthy) {
		_ = c.attemptStart(now)
		return true
	}
	return !exhausted && c.chain.exhausted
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
		return false
	}
	response, err := client.Do(req)
	if err != nil {
		return false
	}
	response.Body.Close()
	return response.StatusCode == http.StatusNoContent
}
