package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

type operation struct {
	context context.Context
	request request
	result  chan status
	written chan struct{}
}

func (op operation) reply(s status) {
	op.result <- s
}

func submit(queue chan<- operation, done <-chan struct{}, op operation) (status, bool) {
	select {
	case queue <- op:
	case <-done:
		return status{}, false
	case <-op.context.Done():
		return status{}, false
	}
	select {
	case s := <-op.result:
		return s, true
	case <-done:
		return status{}, false
	case <-op.context.Done():
		return status{}, false
	}
}

func lockFile(path string, mode int) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = private(path, 0600); err == nil {
		err = syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func waitForLock(path string) (*os.File, error) {
	for attempt := 0; attempt < 25; attempt++ {
		lock, err := lockFile(path, syscall.LOCK_EX)
		if err == nil || (!errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN)) {
			return lock, err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, errors.New("lock was not released")
}

func serve(autonomous bool) error {
	// Xray receives SIGKILL on creator-thread death. Every managed exec runs
	// on this thread, including starts triggered by the background monitor.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	syscall.Umask(077)
	run, err := safeRuntime()
	if err != nil {
		return err
	}
	launch, err := lockFile(filepath.Join(run, "maintenance.lock"), syscall.LOCK_SH)
	if err != nil {
		return errors.New("component maintenance is in progress or unavailable")
	}
	defer launch.Close()
	lock, err := lockFile(filepath.Join(run, "controller.lock"), syscall.LOCK_EX)
	if err != nil {
		return errors.New("another controller holds the lock or the lock is unsafe")
	}
	defer lock.Close()
	if pending, err := updatePending(run); pending || err != nil {
		return errors.New("component update was interrupted; retry the confirmed update")
	}
	c, err := openController(run)
	if err != nil {
		return err
	}
	c.diag, c.diagError = openDiagnosticLog(run)
	c.logDiagnostic("info", "controller.started", "Controller process started; Android boot_id="+c.boot, 0, "startup", nil)
	c.desired, err = desiredAt(c.home)
	c.intentError = errorText(err)
	c.logDiagnostic("info", "controller.intent_loaded", "Saved Start intent: "+map[bool]string{true: "running", false: "stopped"}[c.desired], 0, "startup", nil)
	paused, err := c.paused()
	if err != nil {
		return err
	}
	if paused && autonomous {
		c.logDiagnostic("warn", "controller.autostart_paused", "Autostart is paused for this Android boot; saved Start intent was not resumed", 0, "startup", nil)
		return nil
	}
	if paused {
		c.logDiagnostic("info", "controller.resume", "Explicit controller launch is clearing the boot-scoped pause", 0, "startup", nil)
		if err := c.resume(); err != nil {
			c.logDiagnostic("error", "controller.resume_failed", err.Error(), 0, "startup", nil)
			return err
		}
	}
	token, err := accessToken(c.home)
	if err != nil {
		return err
	}
	listener, err := privateListener(run)
	if err != nil {
		return err
	}
	defer listener.Close()

	queue := make(chan operation)
	done := make(chan struct{})
	defer close(done)
	go listenCLI(listener, queue, done)

	// CLI remains available if the HTTP port is occupied. Try binding again
	// on the monitor tick so releasing the port requires no daemon restart.
	api := localAPI(token, func(ctx context.Context, req request) (status, bool) {
		return submit(queue, done, operation{ctx, req, make(chan status, 1), nil})
	})
	defer api.Close()
	bindAPI := func() {
		if c.apiListening {
			return
		}
		tcp, err := net.Listen("tcp4", apiAddress)
		if err == nil {
			c.apiListening = true
			go func() { _ = api.Serve(tcp) }()
		}
	}
	bindAPI()
	launch.Close()
	if s, err := c.settings(); err == nil && s.Autostart && !autonomous {
		_ = startSupervisor()
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	c.guardPending = true
	controllerLoop(c, queue, tick.C, bindAPI)
	return nil
}

func controllerLoop(c *controller, queue <-chan operation, ticks <-chan time.Time, bindAPI func()) {
	if !c.desired && c.guardPending {
		c.maintainStoppedGuards(status{})
	}
	snapshot := c.report()
	nextSample := time.Now().Add(monitorInterval)
	for {
		check := c.health
		var healthResult <-chan bool
		if check != nil {
			healthResult = check.result
		}
		sw := c.switching
		var prepared <-chan switchPreparation
		if sw != nil {
			prepared = sw.result
		}
		select {
		case result := <-prepared:
			c.finishSwitch(sw, result)
			snapshot = c.report()
		case op := <-queue:
			if op.context.Err() != nil {
				continue
			}
			if op.request.Action == "_snapshot" {
				op.reply(snapshot)
				continue
			}
			s, shutdown := c.execute(op.request)
			if op.request.Action == "diagnostics" {
				// Do not retain the potentially multi-megabyte export in the
				// frequently polled status snapshot.
				snapshot = c.report()
			} else if op.request.Action != "check" && op.request.Action != "preflight" {
				snapshot = s
				snapshot.OK = true
			}
			op.reply(s)
			if shutdown {
				select {
				case <-op.written:
				case <-time.After(3 * time.Second):
				}
				return
			}
		case healthy := <-healthResult:
			if c.finishHealthCheck(time.Now(), check, healthy) {
				snapshot = c.report()
			}
		case now := <-ticks:
			sample := !now.Before(nextSample)
			if sample {
				bindAPI()
				snapshot = c.report()
				nextSample = now.Add(monitorInterval)
			}
			lastRetry, lastFailure := c.retryAt, c.failure
			changed := c.maintain(now, sample, snapshot)
			auxChanged := c.collectAux()
			statsChanged := c.pollTraffic(now)
			cleanupChanged := sample && c.cleanupSwitch()

			probeAt := now
			if c.chain != nil && c.chain.waitingStandby {
				probeAt = time.Now()
			}
			probeChanged := c.startHealthCheck(probeAt)
			if probeChanged || cleanupChanged || statsChanged || auxChanged || changed || lastRetry != c.retryAt || lastFailure != c.failure || snapshot.PID != c.pid() {
				snapshot = c.report()
			}
		}
	}
}

func discardLogger() *log.Logger {
	return log.New(io.Discard, "", 0)
}

func privateListener(run string) (net.Listener, error) {
	socket := filepath.Join(run, "control.sock")
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode().Type() != os.ModeSocket {
			return nil, errors.New("controller socket path is occupied")
		}
		if err := os.Remove(socket); err != nil {
			return nil, errors.New("cannot remove stale controller socket")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("cannot inspect controller socket")
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return nil, errors.New("cannot bind private controller socket")
	}
	if private(socket, os.ModeSocket|0700) != nil || os.Chmod(socket, 0600) != nil {
		listener.Close()
		return nil, errors.New("cannot restrict private controller socket")
	}
	return listener, nil
}

func listenCLI(listener net.Listener, queue chan<- operation, done <-chan struct{}) {
	// Only root can connect. Limit reader goroutines even on the private socket.
	readers := make(chan struct{}, 8)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case readers <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		go func() {
			defer func() { <-readers }()
			serveCLI(conn, queue, done)
		}()
	}
}

func serveCLI(conn net.Conn, queue chan<- operation, done <-chan struct{}) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var req request
	d := json.NewDecoder(io.LimitReader(conn, maxJSON+1024))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || req.Schema != schema || req.Action == "_snapshot" {
		s := baseStatus("unknown")
		s.OK, s.Message = false, "invalid controller request"
		writeResponse(conn, s)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 145*time.Second)
	defer cancel()
	written := make(chan struct{})
	defer close(written)
	s, ok := submit(queue, done, operation{ctx, req, make(chan status, 1), written})
	if ok {
		writeResponse(conn, s)
	}
}

func writeResponse(conn net.Conn, s status) {
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_ = json.NewEncoder(conn).Encode(s)
}
