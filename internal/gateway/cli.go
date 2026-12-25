package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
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
	"configure", "import", "clone-profile", "select", "chains", "delete", "delete-chain", "shutdown", "crash-xray"}

func CLI(args []string, input io.Reader, output, stderr io.Writer) int {
	if len(args) == 0 || (len(args) == 1 && slices.Contains([]string{"help", "--help", "-h"}, args[0])) {
		fmt.Fprintln(output, "xray-lite {"+strings.Join(commands, "|")+"} [--json]")
		return 0
	}
	action := args[0]
	if action == "_api-version" && len(args) == 1 {
		fmt.Fprintln(output, apiVersion)
		return 0
	}
	if action == "_bootstrap" && (len(args) == 1 || (len(args) == 2 && args[1] == "update")) && supportedDevice() {
		syscall.Umask(077)
		paused := false
		if len(args) == 2 {
			run, err := safeRuntime()
			if err != nil {
				fmt.Fprintln(stderr, "XLG_ERROR controller_start 1")
				return 1
			}
			c, err := openController(run)
			if err == nil {
				paused, err = c.paused()
			}
			if err != nil {
				fmt.Fprintln(stderr, "XLG_ERROR controller_start 1")
				return 1
			}
		}
		if !paused {
			s, err := call(request{Schema: schema, Action: "status"})
			if err != nil || s.APIVersion != apiVersion {
				fmt.Fprintln(stderr, "XLG_ERROR controller_start 1")
				return 1
			}
		}
		var token string
		if err := readPrivate(filepath.Join(Home, "api-token.json"), &token); err != nil {
			fmt.Fprintln(stderr, "XLG_ERROR token_read 1")
			return 1
		}
		fmt.Fprintln(output, "XLG_TOKEN "+token)
		return 0
	}
	if (action == "_serve" || action == "_supervise" || action == "_replace") && supportedDevice() {
		var err error
		switch {
		case action == "_serve" && (len(args) == 1 || (len(args) == 2 && args[1] == "autonomous")):
			err = serve(len(args) == 2)
		case action == "_supervise" && len(args) == 1:
			err = supervise()
		case action == "_replace" && len(args) == 3:
			err = replaceComponents(args[1], args[2])
		default:
			err = errors.New("invalid internal operation")
		}
		if err != nil {
			var failure updateError
			if errors.As(err, &failure) {
				fmt.Fprintf(stderr, "XLG_ERROR %s 1\n", failure.step)
			} else {
				fmt.Fprintln(stderr, err)
			}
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
		case "configure", "import", "clone-profile", "select", "chains", "delete", "delete-chain":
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
		if req.Action == "shutdown" {
			return shutdownAbsent(run)
		}
		if err := launch("_serve"); err != nil {
			return s, err
		}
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
	return sendCommand(conn, req)
}

func sendCommand(conn net.Conn, req request) (status, error) {
	var s status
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

func (c *controller) execute(req request) (status, bool) {
	var err error
	if req.Action != "status" && req.Action != "check" && req.Action != "preflight" {
		c.logDiagnostic("info", "command.received", "Controller command: "+req.Action, c.recoveryAttempts, req.Action, nil)
	}
	if c.switching != nil && slices.Contains([]string{"start", "restart", "select", "import", "chains", "delete", "clone-profile", "delete-chain", "probe"}, req.Action) {
		s := c.report()
		s.OK, s.Message = false, "VPN switch in progress; wait or stop Gateway"
		return s, false
	}
	switch req.Action {
	case "status":
	case "diagnostics":
		s := c.report()
		s.DiagnosticEvents = readAllDiagnosticEvents(c.run)
		return s, false
	case "preflight":
		err = c.preflight()
	case "start", "restart":
		err = c.startExplicit(req.Action == "restart")
	case "stop", "cleanup":
		c.resetChain()
		err = errors.Join(c.setDesired(false), c.stop(req.Action == "cleanup"))
	case "shutdown", "_maintenance":
		if req.Action == "shutdown" {
			err = c.pause()
		}
		if err == nil {
			c.suspended = true
			c.clearRetry()
			c.resetChain()
			err = c.stop(false)
		}
	case "crash-xray":
		err = c.crashXray()
	case "check":
		s, err := c.check()
		if err != nil {
			s.OK, s.Message = false, err.Error()
		}
		return s, false
	case "configure":
		err = c.configure(req.Data)
	case "profile":
		var input struct {
			Name string `json:"name"`
		}
		if err = decode(req.Data, &input); err == nil {
			var profiles Profiles
			profiles, err = c.profiles()
			if err == nil {
				if p, ok := profiles.Entries[input.Name]; ok {
					s := c.report()
					s.EditLink = p.shareLink(input.Name)
					return s, false
				} else {
					err = errors.New("VPN profile does not exist")
				}
			}
		}
	case "import", "select", "delete":
		err = c.updateProfiles(req.Action, req.Data)
	case "clone-profile":
		err = c.cloneProfile(req.Data)
	case "chains":
		err = c.saveChain(req.Data)
	case "delete-chain":
		err = c.deleteChain(req.Data)
	case "probe":
		err = c.manualProbe(req.Data)
	default:
		err = errors.New("unsupported controller command")
	}
	switch req.Action {
	case "stop", "cleanup", "shutdown", "_maintenance", "configure":
		c.failure = ""
		if err != nil {
			c.failure = err.Error()
		}
	}
	s := c.report()
	if err == nil && (req.Action == "start" || req.Action == "restart") && !s.Switching && s.State != "running" && s.State != "waiting_vpn" {
		err = errors.New(s.Message)
	}
	if err != nil {
		s.OK, s.Message = false, err.Error()
		c.logDiagnostic("error", "command.failed", req.Action+": "+err.Error(), c.recoveryAttempts, req.Action, nil)
	} else if req.Action != "status" && req.Action != "check" && req.Action != "preflight" {
		c.logDiagnostic("info", "command.completed", "Controller command completed: "+req.Action, c.recoveryAttempts, req.Action, nil)
	}
	return s, (req.Action == "shutdown" || req.Action == "_maintenance") && err == nil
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
