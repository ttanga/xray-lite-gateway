package gateway

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const updateMarker = "update-pending.json"

func updatePending(run string) (bool, error) {
	var pending bool
	err := readPrivate(filepath.Join(run, updateMarker), &pending)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return pending, err
}

type updateError struct{ step string }

func (e updateError) Error() string { return "component update failed at " + e.step }

func replaceComponents(stage, kind string) error {
	syscall.Umask(077)
	parent := filepath.Dir(Home)
	if kind != "both" && kind != "controller" || filepath.Dir(filepath.Dir(stage)) != parent ||
		filepath.Base(stage) != "bin" || filepath.Clean(stage) != stage ||
		private(filepath.Dir(stage), fs.ModeDir|0700) != nil || private(stage, fs.ModeDir|0700) != nil {
		return updateError{"update_staging"}
	}
	core := filepath.Join(stage, "xray-lite")
	xray := filepath.Join(stage, "xray")
	if syncExecutable(core) != nil || (kind == "both" && syncExecutable(xray) != nil) {
		return updateError{"update_verify"}
	}
	run, err := safeRuntime()
	if err != nil {
		return updateError{"update_paths"}
	}
	maintenance, err := lockFile(filepath.Join(run, "maintenance.lock"), syscall.LOCK_EX)
	if err != nil {
		return updateError{"update_lock"}
	}
	defer maintenance.Close()
	c, err := openController(run)
	if err != nil {
		return updateError{"update_runtime"}
	}
	paused, err := c.paused()
	if err != nil {
		return updateError{"update_pause"}
	}
	wasRunning, err := quiesceForUpdate(c)
	if err != nil {
		return err
	}
	lock, err := waitForLock(filepath.Join(run, "controller.lock"))
	if err != nil {
		return updateError{"update_controller_lock"}
	}
	defer lock.Close()
	marker := filepath.Join(run, updateMarker)
	if err := writePrivate(marker, true); err != nil {
		return updateError{"update_marker"}
	}
	if err := activateExecutables(stage, filepath.Dir(installedController()), kind == "both"); err != nil {
		return err
	}
	if err := os.Remove(marker); err != nil {
		return updateError{"update_marker"}
	}
	lock.Close()
	maintenance.Close()
	desired, err := desiredAt(c.home)
	if err != nil {
		return updateError{"update_intent"}
	}
	if !paused && (wasRunning || desired) {
		if err := launch("_serve"); err != nil {
			return updateError{"update_restart"}
		}
	}
	return nil
}

func quiesceForUpdate(c *controller) (bool, error) {
	socket := filepath.Join(c.run, "control.sock")
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		// A dead daemon leaves guards behind. Use the same ownership record
		// and Stop path before touching either executable.
		lock, err := waitForLock(filepath.Join(c.run, "controller.lock"))
		if err != nil {
			return false, updateError{"update_controller_lock"}
		}
		defer lock.Close()
		if err := c.stop(false); err != nil {
			return false, updateError{"update_protection"}
		}
		return false, nil
	}
	if err != nil {
		return false, updateError{"update_socket"}
	}
	s, err := sendCommand(conn, request{Schema: schema, Action: "status"})
	if err != nil || !s.OK {
		return false, updateError{"update_status"}
	}
	action := "_maintenance"
	if s.APIVersion == 0 {
		// The pre-API daemon has no persisted intent. Preserve an active
		// child observed just before its existing Shutdown operation.
		if err := writePrivate(filepath.Join(c.home, "intent.json"), s.PID != 0); err != nil {
			return false, updateError{"update_intent"}
		}
		action = "shutdown"
	}
	conn, err = net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return false, updateError{"update_socket"}
	}
	stopped, err := sendCommand(conn, request{Schema: schema, Action: action})
	if err != nil || !stopped.OK || stopped.PID != 0 {
		return false, updateError{"update_protection"}
	}
	return true, nil
}

func syncExecutable(path string) error {
	if err := private(path, 0700); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func activateExecutables(stage, bin string, both bool) error {
	targetXray := filepath.Join(bin, "xray")
	backup := filepath.Join(stage, "xray.previous")
	hadXray := false
	if both {
		if info, err := os.Lstat(targetXray); err == nil {
			if !info.Mode().IsRegular() || os.Link(targetXray, backup) != nil {
				return updateError{"update_backup"}
			}
			hadXray = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return updateError{"update_backup"}
		}
		if err := os.Rename(filepath.Join(stage, "xray"), targetXray); err != nil {
			_ = os.Remove(backup)
			return updateError{"update_xray"}
		}
	}
	if err := os.Rename(filepath.Join(stage, "xray-lite"), filepath.Join(bin, "xray-lite")); err != nil {
		if both {
			var restoreErr error
			if hadXray {
				restoreErr = os.Rename(backup, targetXray)
			} else {
				restoreErr = os.Remove(targetXray)
			}
			if restoreErr != nil {
				return updateError{"update_restore_xray"}
			}
		}
		return updateError{"update_controller"}
	}
	if hadXray {
		_ = os.Remove(backup)
	}
	return nil
}
