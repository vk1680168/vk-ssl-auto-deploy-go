package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"vk-ssl-auto-deploy-go/internal/config"
)

func TestPortCancellationBeforeStopLeavesServiceUntouched(t *testing.T) {
	a, _, runner := testApp(t, "", nil)
	runner.active = true
	c, err := a.readConfig()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = a.applyPortChangeContext(ctx, c.GetPort(), true, func() error {
		t.Fatal("saved after cancellation")
		return nil
	})
	if !errors.Is(err, context.Canceled) || !runner.active || len(runner.calls) != 0 {
		t.Fatalf("cancelled operation touched service: %v, calls=%v", err, runner.calls)
	}
}

func TestPortCancellationRestoresConfigurationAndService(t *testing.T) {
	for _, phase := range []string{"stop", "save", "start", "ready"} {
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			a, _, runner := testApp(t, "", func(w http.ResponseWriter, r *http.Request) {
				if phase == "ready" {
					cancel()
				}
				fmt.Fprint(w, `{"code":0,"data":{"isRunning":false}}`)
			})
			runner.active = true
			original, err := a.readConfig()
			if err != nil {
				t.Fatal(err)
			}
			previous := original.GetPort()
			// Connect health probes to the fixture even while the saved port differs.
			a.portOverride = previous
			starts, saves := 0, 0
			runner.stop = func() error {
				if phase == "stop" {
					cancel()
				}
				return nil
			}
			runner.start = func() error {
				starts++
				if phase == "start" || starts > 1 {
					// Repeated cancellation must not affect the recovery context.
					cancel()
				}
				return nil
			}
			err = a.applyPortChangeContext(ctx, previous, true, func() error {
				saves++
				if err := original.Edit(func(v *config.Values) error {
					v.Port = previous%65535 + 1
					return nil
				}); err != nil {
					return err
				}
				if phase == "save" {
					cancel()
				}
				return nil
			})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("lost cancellation: %v", err)
			}
			current, readErr := a.readConfig()
			if readErr != nil {
				t.Fatal(readErr)
			}
			wantSaves, wantStarts := 1, 1
			if phase == "stop" {
				wantSaves = 0
			}
			if phase == "start" || phase == "ready" {
				wantStarts = 2
			}
			if current.GetPort() != previous || !runner.active || saves != wantSaves || starts != wantStarts {
				t.Fatalf("recovery: port=%d active=%t saves=%d starts=%d", current.GetPort(), runner.active, saves, starts)
			}
		})
	}
}

func TestPortCancellationRestoresStoppedServiceState(t *testing.T) {
	a, _, runner := testApp(t, "", nil)
	c, err := a.readConfig()
	if err != nil {
		t.Fatal(err)
	}
	previous := c.GetPort()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err = a.applyPortChangeContext(ctx, previous, false, func() error {
		if err := c.Edit(func(v *config.Values) error { v.Port = previous + 1; return nil }); err != nil {
			return err
		}
		cancel()
		return nil
	})
	current, readErr := a.readConfig()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !errors.Is(err, context.Canceled) || runner.active || current.GetPort() != previous || len(runner.calls) != 0 {
		t.Fatalf("stopped state not restored: %v, calls=%v", err, runner.calls)
	}
}

func TestPortSaveFailurePreservesConfigAndRunningState(t *testing.T) {
	for _, active := range []bool{true, false} {
		t.Run(fmt.Sprintf("active=%t", active), func(t *testing.T) {
			a, _, runner := testApp(t, "", func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `{"code":0,"data":{"isRunning":false}}`)
			})
			runner.active = active
			original, err := a.readConfig()
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(a.configPath)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(a.configPath)
			if err != nil {
				t.Fatal(err)
			}
			starts, saves := 0, 0
			runner.start = func() error { starts++; return nil }
			saveErr := errors.New("configuration filesystem is read-only")
			err = a.applyPortChange(original.GetPort(), active, func() error {
				saves++
				if runner.active {
					t.Fatal("configuration saved before stopping service")
				}
				return saveErr
			})
			if !errors.Is(err, saveErr) {
				t.Fatalf("save failure lost: %v", err)
			}
			wantStarts := 0
			if active {
				wantStarts = 1
			}
			if saves != 1 || starts != wantStarts || runner.active != active {
				t.Fatalf("saves=%d starts=%d active=%t", saves, starts, runner.active)
			}
			after, err := os.Stat(a.configPath)
			if err != nil {
				t.Fatal(err)
			}
			current, err := os.ReadFile(a.configPath)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, after) || !bytes.Equal(data, current) {
				t.Fatal("failed atomic save caused a second write of the original config")
			}
		})
	}
}

func TestPortStopTimeoutRestoresServiceWithoutSaving(t *testing.T) {
	a, _, runner := testApp(t, "", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"code":0,"data":{"isRunning":false}}`)
	})
	c, err := a.readConfig()
	if err != nil {
		t.Fatal(err)
	}
	runner.active = true
	// The stop job can outlive a timed-out systemctl client.
	runner.stop = func() error { return context.DeadlineExceeded }
	err = a.applyPortChange(c.GetPort(), true, func() error {
		t.Fatal("saved configuration after a failed stop")
		return nil
	})
	if !errors.Is(err, context.DeadlineExceeded) || !runner.active {
		t.Fatalf("service not recovered: %v active=%t", err, runner.active)
	}
}

func TestPortSaveFailureReportsRecoveryFailure(t *testing.T) {
	a, _, runner := testApp(t, "", nil)
	c, err := a.readConfig()
	if err != nil {
		t.Fatal(err)
	}
	runner.active = true
	runner.start = func() error { return errors.New("service start failed") }
	err = a.applyPortChange(c.GetPort(), true, func() error { return errors.New("disk full") })
	if err == nil || !strings.Contains(err.Error(), "disk full") || !strings.Contains(err.Error(), "service start failed") {
		t.Fatalf("save or recovery failure lost: %v", err)
	}
}
