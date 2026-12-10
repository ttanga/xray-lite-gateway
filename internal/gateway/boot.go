package gateway

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

const serviceDirectory = "/data/adb/service.d"
const serviceName = "xray-lite-gateway.sh"
const serviceScript = "#!/system/bin/sh\nexec " + Home + "/bin/xray-lite _supervise\n"

func installService() error {
	if err := os.Mkdir(serviceDirectory, 0755); err != nil && !errors.Is(err, fs.ErrExist) {
		return errors.New("cannot create Magisk service.d directory")
	}
	if private(serviceDirectory, fs.ModeDir|0700) != nil && private(serviceDirectory, fs.ModeDir|0755) != nil {
		return errors.New("unsafe Magisk service.d directory")
	}
	path := filepath.Join(serviceDirectory, serviceName)
	if _, err := os.Lstat(path); err == nil {
		if err := private(path, 0700); err != nil {
			return errors.New("Magisk launcher has unsafe owner, type or permissions")
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != serviceScript {
			return errors.New("Magisk launcher path already contains a different script")
		}
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return errors.New("cannot inspect Magisk launcher")
	}
	f, err := os.CreateTemp(serviceDirectory, ".xlg-")
	if err != nil {
		return errors.New("cannot stage Magisk launcher")
	}
	defer os.Remove(f.Name())
	_, writeErr := f.WriteString(serviceScript)
	modeErr := f.Chmod(0700)
	closeErr := f.Close()
	// Link is atomic and refuses to replace another root tool's script.
	if errors.Join(writeErr, modeErr, closeErr) != nil || os.Link(f.Name(), path) != nil {
		return errors.New("cannot install Magisk launcher")
	}
	return nil
}

func (c *controller) paused() (bool, error) {
	var boot string
	err := readPrivate(filepath.Join(c.run, "paused.json"), &boot)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil || boot == "" {
		return false, errors.New("cannot verify the Controller shutdown marker")
	}
	return boot == c.boot, nil
}

func (c *controller) pause() error {
	if err := writePrivate(filepath.Join(c.run, "paused.json"), c.boot); err != nil {
		return errors.New("cannot persist the Controller shutdown marker")
	}
	return nil
}

func (c *controller) resume() error {
	if err := os.Remove(filepath.Join(c.run, "paused.json")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("cannot clear the Controller shutdown marker")
	}
	wasSuspended := c.suspended
	c.suspended = false
	if s, err := c.settings(); wasSuspended && err == nil && s.Autostart {
		return startSupervisor()
	}
	return nil
}

func shutdownAbsent(run string) (status, error) {
	s := baseStatus("stopped")
	maintenance, err := lockFile(filepath.Join(run, "maintenance.lock"), syscall.LOCK_SH)
	if err != nil {
		return s, errors.New("component maintenance is in progress")
	}
	defer maintenance.Close()
	lock, err := lockFile(filepath.Join(run, "controller.lock"), syscall.LOCK_EX)
	if err != nil {
		return s, errors.New("controller is starting or busy; retry shutdown")
	}
	defer lock.Close()
	c, err := openController(run)
	if err != nil {
		return s, err
	}
	if err := c.pause(); err != nil {
		return s, err
	}
	s.Controller = "stopped"
	s.Desired, _ = desiredAt(c.home)
	return s, nil
}

func installedController() string {
	return filepath.Join(Home, "bin", "xray-lite")
}

func launch(args ...string) error {
	path := installedController()
	if err := private(path, 0700); err != nil {
		return errors.New("controller executable is missing or unsafe")
	}
	cmd := exec.Command(path, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Env = []string{"PATH=/system/bin:/system/xbin", "LC_ALL=C"}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("cannot launch %s", args[0])
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func startSupervisor() error {
	return launch("_supervise")
}

func supervise() error {
	syscall.Umask(077)
	run, err := safeRuntime()
	if err != nil {
		return err
	}
	lock, err := waitForLock(filepath.Join(run, "supervisor.lock"))
	if err != nil {
		return nil
	}
	defer lock.Close()
	c, err := openController(run)
	if err != nil {
		return err
	}
	image, err := os.Stat("/proc/self/exe")
	if err != nil {
		return errors.New("cannot identify the running supervisor")
	}
	var retryAt, healthySince time.Time
	backoff := time.Second
	for {
		s, err := c.settings()
		if err != nil || !s.Autostart {
			return err
		}
		if paused, err := c.paused(); paused || err != nil {
			return err
		}
		// Wait out updates without holding any lock needed by the updater.
		maintenance, err := lockFile(filepath.Join(run, "maintenance.lock"), syscall.LOCK_SH)
		if err == nil {
			if pending, err := updatePending(run); pending || err != nil {
				maintenance.Close()
				time.Sleep(2 * time.Second)
				continue
			}
			installed, statErr := os.Stat(installedController())
			if statErr == nil && !os.SameFile(image, installed) {
				maintenance.Close()
				lock.Close()
				return startSupervisor()
			}
			conn, err := net.DialTimeout("unix", filepath.Join(run, "control.sock"), time.Second)
			now := time.Now()
			if err == nil {
				conn.Close()
				if healthySince.IsZero() {
					healthySince = now
				} else if now.Sub(healthySince) >= time.Minute {
					backoff = time.Second
					retryAt = time.Time{}
				}
			} else if !now.Before(retryAt) {
				healthySince = time.Time{}
				_ = launch("_serve", "autonomous")
				retryAt = now.Add(backoff)
				backoff = min(backoff*2, 30*time.Second)
			} else {
				healthySince = time.Time{}
			}
			maintenance.Close()
		}
		time.Sleep(2 * time.Second)
	}
}
