package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
)

type request struct {
	Schema int             `json:"schema"`
	Action string          `json:"action"`
	Data   json.RawMessage `json:"data,omitempty"`
}

var commands = []string{"version", "preflight", "start", "stop", "restart", "status", "check", "cleanup",
	"configure", "import", "select", "shutdown", "crash-xray"}

func CLI(args []string, input io.Reader, output, stderr io.Writer) int {
	if len(args) == 0 || (len(args) == 1 && slices.Contains([]string{"help", "--help", "-h"}, args[0])) {
		fmt.Fprintln(output, "xray-lite {"+strings.Join(commands, "|")+"} [--json]")
		return 0
	}
	action := args[0]
	if action == "_serve" && len(args) == 1 && supportedDevice() {
		if err := serve(); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	jsonOutput := len(args) == 2 && args[1] == "--json"
	if !slices.Contains(commands, action) || (len(args) != 1 && !jsonOutput) {
		fmt.Fprintln(stderr, "invalid command or options; see xray-lite --help")
		return 2
	}
	s := baseStatus("unknown")
	switch {
	case action == "version":
		s.Message = Version
	case !supportedDevice():
		s.OK, s.State, s.Message = false, "error", "requires Magisk root on Android ARM64"
	case private(Home, fs.ModeDir|0700) != nil:
		s.OK, s.State, s.Message = false, "not_installed", "private product directory is missing or unsafe"
	default:
		req := request{Schema: schema, Action: action}
		var err error
		switch action {
		case "configure", "import", "select":
			req.Data, err = io.ReadAll(io.LimitReader(input, maxJSON+1))
			var value any
			if err != nil || decode(req.Data, &value) != nil || value == nil {
				err = errors.New("invalid JSON on stdin")
			}
		}
		if err == nil {
			s, err = call(req)
		}
		if err != nil {
			s = baseStatus("unknown")
			s.OK, s.Message = false, err.Error()
		}
	}
	if jsonOutput {
		if err := json.NewEncoder(output).Encode(s); err != nil {
			return 1
		}
	} else if action == "version" {
		fmt.Fprintln(output, s.GatewayVersion)
	} else {
		fmt.Fprintf(output, "state=%s gateway=%s xray=%s profile=%s running_profile=%s xray_pid=%d\n",
			s.State, s.GatewayVersion, s.XrayVersion, s.ActiveProfile, s.RunningProfile, s.PID)
		if s.LAN != nil {
			fmt.Fprintf(output, "lan=%s address=%s subnet=%s upstream=%s source=%s destination=%s port=%d\n",
				s.LAN.Interface, s.LAN.Address, s.LAN.Subnet, s.LAN.Upstream, s.LAN.Source, s.LAN.Destination, s.LAN.Port)
		}
		fmt.Fprintf(output, "guard4=%t guard6=%t listener_guard=%t capture=%t policy_routing=%t listeners=%t low_latency=%s\n",
			s.GuardIPv4, s.GuardIPv6, s.ListenerGuard, s.Capture, s.PolicyRouting, s.Listeners, s.LowLatency)
		if s.Message != "" {
			fmt.Fprintln(output, s.Message)
		}
	}
	if !s.OK {
		return 1
	}
	return 0
}

func supportedDevice() bool {
	return runtime.GOOS == "android" && runtime.GOARCH == "arm64" && os.Geteuid() == 0
}

func safeRuntime() (string, error) {
	if err := private(filepath.Dir(Home), fs.ModeDir|0700); err != nil {
		return "", errors.New("parent root directory is missing or unsafe")
	}
	if err := private(Home, fs.ModeDir|0700); err != nil {
		return "", errors.New("product root directory is missing or unsafe")
	}
	if err := private(filepath.Join(Home, "bin"), fs.ModeDir|0700); err != nil {
		return "", errors.New("binary directory is missing or unsafe")
	}
	run := filepath.Join(Home, "run")
	if err := os.Mkdir(run, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", errors.New("cannot create private runtime directory")
	}
	if err := private(run, fs.ModeDir|0700); err != nil {
		return "", errors.New("runtime directory has unsafe owner, type or permissions")
	}
	return run, nil
}

func call(req request) (status, error) {
	var s status
	run, err := safeRuntime()
	if err != nil {
		return s, err
	}
	socket := filepath.Join(run, "control.sock")
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		path := filepath.Join(Home, "bin", "xray-lite")
		if err := private(path, 0700); err != nil {
			return s, errors.New("controller executable is missing or unsafe")
		}
		cmd := exec.Command(path, "_serve")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		cmd.Env = []string{"PATH=/system/bin:/system/xbin", "LC_ALL=C"}
		if err := cmd.Start(); err != nil {
			return s, errors.New("cannot launch the local controller")
		}
		_ = cmd.Process.Release()
		until := time.Now().Add(3 * time.Second)
		for time.Now().Before(until) {
			conn, err = net.DialTimeout("unix", socket, time.Second)
			if err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	if err != nil {
		return s, errors.New("cannot reach the private controller socket")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(150 * time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return s, errors.New("cannot send controller command")
	}
	if err := json.NewDecoder(io.LimitReader(conn, 2*maxJSON)).Decode(&s); err != nil || s.Schema != schema {
		return s, errors.New("controller did not return a compatible response")
	}
	return s, nil
}

func openController(run string) (*controller, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) == "" {
		return nil, errors.New("cannot read Android boot ID")
	}
	return &controller{home: Home, run: run, boot: strings.TrimSpace(string(boot)),
		xray: filepath.Join(Home, "bin", "xray")}, nil
}

func serve() error {
	// Xray receives SIGKILL on creator-thread death. Keep this thread for the
	// whole controller lifetime, including every exec of its managed child.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	syscall.Umask(077)
	run, err := safeRuntime()
	if err != nil {
		return err
	}
	c, err := openController(run)
	if err != nil {
		return err
	}
	lockPath := filepath.Join(run, "controller.lock")
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("cannot open controller lock")
	}
	defer lock.Close()
	if err := private(lockPath, 0600); err != nil {
		return errors.New("unsafe controller lock")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another controller already holds the lock")
	}
	socket := filepath.Join(run, "control.sock")
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeType != os.ModeSocket {
			return errors.New("controller socket path is occupied")
		}
		if err := os.Remove(socket); err != nil {
			return errors.New("cannot remove stale controller socket")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return errors.New("cannot inspect controller socket")
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return errors.New("cannot bind controller socket")
	}
	defer listener.Close()
	if err := private(socket, os.ModeSocket|0700); err != nil {
		return errors.New("unsafe controller socket")
	}
	if err := os.Chmod(socket, 0600); err != nil {
		return errors.New("cannot restrict controller socket permissions")
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		shutdown := c.handle(conn)
		conn.Close()
		if shutdown {
			return nil
		}
	}
}

func (c *controller) handle(conn net.Conn) bool {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var req request
	d := json.NewDecoder(io.LimitReader(conn, maxJSON+1024))
	d.DisallowUnknownFields()
	var err error
	if d.Decode(&req) != nil || req.Schema != schema {
		err = errors.New("invalid controller request")
	} else {
		switch req.Action {
		case "status":
		case "preflight":
			err = c.preflight()
		case "start":
			err = c.start()
		case "stop", "cleanup", "shutdown":
			err = c.stop(req.Action == "cleanup")
		case "crash-xray":
			err = c.crashXray()
		case "restart":
			if err = c.stop(false); err == nil {
				err = c.start()
			}
		case "check":
			s, err := c.check()
			writeResponse(conn, s, err)
			return false
		case "configure":
			err = c.configure(req.Data)
		case "import", "select":
			err = c.updateProfiles(req.Action, req.Data)
		default:
			err = errors.New("unsupported controller command")
		}
	}
	switch req.Action {
	case "start", "restart", "stop", "cleanup", "shutdown", "configure":
		c.failure = ""
		if err != nil {
			c.failure = err.Error()
		}
	}
	s := c.report()
	if err == nil && (req.Action == "start" || req.Action == "restart") && s.State != "running" {
		err = errors.New(s.Message)
	}
	writeResponse(conn, s, err)
	return req.Action == "shutdown" && err == nil
}

func writeResponse(conn net.Conn, s status, err error) {
	if err != nil {
		s.OK, s.Message = false, err.Error()
	}
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_ = json.NewEncoder(conn).Encode(s)
}

func (c *controller) check() (status, error) {
	s := c.report()
	if s.State != "running" {
		if s.Message == "" {
			s.Message = "local gateway is not running"
		}
		return s, errors.New(s.Message)
	}
	observed, err := observe(s.Settings.LAN)
	if err != nil {
		return s, err
	}
	if !reflect.DeepEqual(observed, *s.LAN) {
		return s, errors.New("LAN parameters changed")
	}
	if err := s.LAN.verifyRoute(); err != nil {
		return s, err
	}
	if s.Settings.LowLatency && s.LowLatency != "verified" {
		return s, errors.New("requested Wi-Fi Low Latency mode is inactive or unknown")
	}
	s.Message = "local checks passed; VPN egress is measured separately"
	return s, nil
}
