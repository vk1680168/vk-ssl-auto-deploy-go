//go:build linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"
)

type portSignalRunner struct {
	*fakeRunner
	signal syscall.Signal
	sent   bool
}

func (r *portSignalRunner) Output(ctx context.Context, name string, args ...string) (string, error) {
	if name == "systemctl" && args[0] == "stop" && !r.sent {
		r.sent = true
		r.active = false
		if err := syscall.Kill(os.Getpid(), r.signal); err != nil {
			return "", err
		}
		<-ctx.Done()
		return "", ctx.Err()
	}
	return r.fakeRunner.Output(ctx, name, args...)
}

// Signals are sent only to an isolated test subprocess. All service commands
// and the health endpoint are fixtures; no host service is stopped or started.
func TestPortSignalRecovery(t *testing.T) {
	if value := os.Getenv("VK_SSL_TEST_PORT_SIGNAL"); value != "" {
		number, err := strconv.Atoi(value)
		if err != nil {
			t.Fatal(err)
		}
		a, _, runner := testApp(t, "", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"code":0,"data":{"isRunning":false}}`)
		})
		runner.active = true
		a.runner = &portSignalRunner{fakeRunner: runner, signal: syscall.Signal(number)}
		c, err := a.readConfig()
		if err != nil {
			t.Fatal(err)
		}
		err = a.applyPortChange(c.GetPort(), true, func() error {
			t.Fatal("saved after receiving a termination signal")
			return nil
		})
		if !errors.Is(err, context.Canceled) || !runner.active || !a.exited {
			t.Fatalf("signal recovery failed: %v, active=%t exited=%t", err, runner.active, a.exited)
		}
		return
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGHUP, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestPortSignalRecovery$")
			cmd.Env = append(os.Environ(), "VK_SSL_TEST_PORT_SIGNAL="+strconv.Itoa(int(sig)))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("signal terminated maintenance before recovery: %v\n%s", err, out)
			}
		})
	}
}
