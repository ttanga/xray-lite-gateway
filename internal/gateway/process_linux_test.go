//go:build linux && !android

package gateway

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestControllerDeathStopsChild(t *testing.T) {
	const helper = "XRAY_LITE_TEST_PARENT"
	if os.Getenv(helper) == "1" {
		runtime.LockOSThread()
		c, err := startChild(exec.Command("/bin/sleep", "15"))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println(c.process.Pid)
		time.Sleep(15 * time.Second)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestControllerDeathStopsChild$")
	cmd.Env = append(os.Environ(), helper+"=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	pid, parseErr := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || parseErr != nil || pid <= 1 {
		t.Fatalf("test controller did not start a child: %v", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/proc/%d/stat", pid)
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			return
		}
		stat := string(data)
		if state := strings.Fields(stat[strings.LastIndex(stat, ")")+1:]); len(state) > 0 && state[0] == "Z" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("child survived the death of its controller")
}
