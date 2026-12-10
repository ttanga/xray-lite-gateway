package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// The controller serializes calls. Only the waiter writes result, before closing done.
type child struct {
	process *os.Process
	done    chan struct{}
	result  error
}

func startChild(cmd *exec.Cmd) (*child, error) {
	cmd.SysProcAttr = childAttrs()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &child{process: cmd.Process, done: make(chan struct{})}
	go func() {
		c.result = cmd.Wait()
		close(c.done)
	}()
	return c, nil
}

func (c *child) running() bool {
	if c == nil {
		return false
	}
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

func (c *child) exitMessage() string {
	if exit, ok := c.result.(*exec.ExitError); ok {
		return fmt.Sprintf("Xray exited unexpectedly (%s)", exit.ProcessState)
	}
	return "Xray exited unexpectedly"
}

func (c *child) stop(grace time.Duration) error {
	if !c.running() {
		return nil
	}
	if err := c.process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return errors.New("could not stop the owned Xray process")
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-c.done:
		return nil
	case <-timer.C:
	}
	if err := c.process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return errors.New("could not kill the owned Xray process")
	}
	hard := time.NewTimer(2 * time.Second)
	defer hard.Stop()
	select {
	case <-c.done:
		return nil
	case <-hard.C:
		return errors.New("owned Xray process did not exit after SIGKILL")
	}
}

func xrayCommand(ctx context.Context, binary string, config []byte, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = []string{"PATH=/system/bin:/system/xbin", "LC_ALL=C", "SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"}
	if config != nil {
		cmd.Stdin = bytes.NewReader(config)
	}
	return cmd
}

var xraySocketName = regexp.MustCompile(`^(route|health-([01]-)?[0-9]{1,2})\.sock(\.lock)?$`)

func (c *controller) clearXraySockets() error {
	entries, err := os.ReadDir(c.run)
	if err != nil {
		return errors.New("cannot inspect Xray runtime sockets")
	}
	for _, entry := range entries {
		if name := entry.Name(); xraySocketName.MatchString(name) {
			err = errors.Join(err, clearXraySocket(filepath.Join(c.run, strings.TrimSuffix(name, ".lock"))))
		}
	}
	return err
}

func clearXraySocket(path string) error {
	for _, file := range []struct {
		path string
		mode os.FileMode
	}{{path, os.ModeSocket | 0600}, {path + ".lock", 0600}} {
		if _, err := os.Lstat(file.path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		check := private(file.path, file.mode)
		if check != nil && file.path == path {
			// The process can die after bind and before chmod(0600).
			check = private(file.path, os.ModeSocket|0700)
		}
		if check != nil || os.Remove(file.path) != nil {
			return errors.New("cannot remove unsafe or stale Xray socket or lock")
		}
	}
	return nil
}

func (c *controller) startXray(config []byte) (*child, error) {
	// We own the controller lock and the previous child is gone. SIGKILL can
	// leave sockets from either set behind.
	if err := c.clearXraySockets(); err != nil {
		return nil, err
	}
	child, err := startChild(xrayCommand(context.Background(), c.xray, config, "run", "-config", "stdin:"))
	if err != nil {
		return nil, errors.New("cannot start Xray")
	}
	return child, nil
}

func testXray(binary string, config []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := xrayCommand(ctx, binary, config, "run", "-test", "-config", "stdin:").Run(); err != nil {
		return errors.New("Xray config check failed. Check the profile and installed ARM64 Xray")
	}
	return nil
}

func xrayVersion(binary string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := xrayCommand(ctx, binary, nil, "version").Output()
	if err == nil {
		line, _, _ := strings.Cut(string(out), "\n")
		parts := strings.Fields(line)
		if len(parts) >= 2 && parts[0] == "Xray" && regexpVersion.MatchString(parts[1]) {
			return parts[1]
		}
	}
	return ""
}
