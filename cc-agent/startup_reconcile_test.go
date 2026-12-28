package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func awaitStartupSignal(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("startup reconciliation did not reach expected point")
	}
}

func TestStartupReconcileCancelBeforeLateTimerDoesNotFlush(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var flushes, restarts atomic.Int32
	r := startStartupReconcile(startupReconcileDeps{
		wait: func(context.Context, time.Duration) bool {
			close(entered)
			<-release
			return true // timer won the race with cancellation
		},
		flush:    func() (bool, error) { flushes.Add(1); return true, nil },
		lastSync: func() time.Time { return time.Time{} },
		restart:  func(context.Context) ([]byte, error) { restarts.Add(1); return nil, nil },
		discard:  func(context.Context) error { return nil },
	})
	awaitStartupSignal(t, entered)
	r.Cancel() // production cancels before HTTP shutdown and joins afterward
	close(release)
	r.Stop()
	if flushes.Load() != 0 || restarts.Load() != 0 {
		t.Fatalf("work after cancel: flush=%d restart=%d", flushes.Load(), restarts.Load())
	}
}

func TestStartupReconcileStopDuringGrace(t *testing.T) {
	enteredGrace := make(chan struct{})
	var flushes, restarts, discards atomic.Int32
	r := startStartupReconcile(startupReconcileDeps{
		wait: func(ctx context.Context, d time.Duration) bool {
			if d == 3*time.Second {
				return true
			}
			if d != 15*time.Second {
				t.Errorf("wait = %v", d)
			}
			close(enteredGrace)
			<-ctx.Done()
			return false
		},
		flush:    func() (bool, error) { flushes.Add(1); return true, nil },
		lastSync: func() time.Time { return time.Time{} },
		restart:  func(context.Context) ([]byte, error) { restarts.Add(1); return nil, nil },
		discard:  func(context.Context) error { discards.Add(1); return nil },
	})
	awaitStartupSignal(t, enteredGrace)
	r.Stop()
	if flushes.Load() != 1 || restarts.Load() != 0 || discards.Load() != 0 {
		t.Fatalf("work after stop: flush=%d restart=%d discard=%d", flushes.Load(), restarts.Load(), discards.Load())
	}
}

// A command may already have been submitted to systemd when shutdown begins.
// We join only the local invocation, never infer that its job is quiescent.
func TestStartupReconcileStopJoinsStartedRestart(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	cancelled := make(chan struct{})
	var flushes, restarts, discards atomic.Int32
	r := startStartupReconcile(startupReconcileDeps{
		wait:     func(ctx context.Context, d time.Duration) bool { return ctx.Err() == nil },
		flush:    func() (bool, error) { flushes.Add(1); return true, nil },
		lastSync: func() time.Time { return time.Time{} },
		restart: func(ctx context.Context) ([]byte, error) {
			restarts.Add(1)
			close(started)
			<-ctx.Done()
			close(cancelled)
			<-release // simulates a local command that hasn't returned yet
			return nil, ctx.Err()
		},
		discard: func(context.Context) error { discards.Add(1); return nil },
	})
	awaitStartupSignal(t, started)
	stopped := make(chan struct{})
	go func() { r.Stop(); close(stopped) }()
	awaitStartupSignal(t, cancelled)
	select {
	case <-stopped:
		t.Fatal("Stop returned while local restart invocation was active")
	default:
	}
	close(release)
	awaitStartupSignal(t, stopped)
	if flushes.Load() != 2 || restarts.Load() != 1 || discards.Load() != 0 {
		t.Fatalf("unexpected work: flush=%d restart=%d discard=%d", flushes.Load(), restarts.Load(), discards.Load())
	}
}

func TestStartupReconcileStopJoinsInflightReflushBeforeRestart(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var flushes, restarts atomic.Int32
	r := startStartupReconcile(startupReconcileDeps{
		wait: func(ctx context.Context, d time.Duration) bool { return ctx.Err() == nil },
		flush: func() (bool, error) {
			if flushes.Add(1) == 2 {
				close(entered)
				<-release
			}
			return true, nil
		},
		lastSync: func() time.Time { return time.Time{} },
		restart:  func(context.Context) ([]byte, error) { restarts.Add(1); return nil, nil },
		discard:  func(context.Context) error { return nil },
	})
	awaitStartupSignal(t, entered)
	r.Cancel()
	stopped := make(chan struct{})
	go func() { r.Stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("Stop returned during in-flight reflush")
	default:
	}
	close(release)
	awaitStartupSignal(t, stopped)
	if flushes.Load() != 2 || restarts.Load() != 0 {
		t.Fatalf("work after stop: flush=%d restart=%d", flushes.Load(), restarts.Load())
	}
}

func TestStartupReconcileStopDuringInitialWait(t *testing.T) {
	entered := make(chan struct{})
	var flushes, restarts, discards atomic.Int32
	r := startStartupReconcile(startupReconcileDeps{
		wait: func(ctx context.Context, d time.Duration) bool {
			if d != 3*time.Second {
				t.Errorf("wait = %v", d)
			}
			close(entered)
			<-ctx.Done()
			return false
		},
		flush:    func() (bool, error) { flushes.Add(1); return true, nil },
		lastSync: func() time.Time { return time.Time{} },
		restart:  func(context.Context) ([]byte, error) { restarts.Add(1); return nil, nil },
		discard:  func(context.Context) error { discards.Add(1); return nil },
	})
	awaitStartupSignal(t, entered)
	r.Stop()
	if flushes.Load() != 0 || restarts.Load() != 0 || discards.Load() != 0 {
		t.Fatalf("work after stop: flush=%d restart=%d discard=%d", flushes.Load(), restarts.Load(), discards.Load())
	}
}

func TestStartupStockStartupRestoresRemovedNamedClient(t *testing.T) {
	t.Setenv("C3_MAIN_WRITER_PROTECTED", "0")
	for _, panelClients := range []string{`[]`, `[{"id":"37c8577d-a5ed-4f7c-936f-d65082cba4e9","email":"retained@example.invalid"}]`} {
		t.Run(panelClients, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.json")
			write := func(name, value string) {
				t.Helper()
				if err := os.WriteFile(name, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			const restoredID = "b161e725-cfe8-406d-8224-76f680d61aeb"
			write(filepath.Join(dir, "users.json"), `{"users":[{"id":"`+restoredID+`","email":"removed@example.invalid"},{"id":"37c8577d-a5ed-4f7c-936f-d65082cba4e9","email":"retained@example.invalid"}]}`)
			write(path, `{"inbounds":[{"tag":"managed","protocol":"vless","settings":{"clients":`+panelClients+`}}],"routing":{"rules":[{"outboundTag":"setup-new"}]}}`)
			store := NewUserStore(&Config{DataDir: dir})
			p := NewConfigPersister(path, []InboundEntry{{Tag: "managed"}}, store)
			if err := store.Load(p.checkEmptyStore); err != nil {
				t.Fatal(err)
			}
			restarts := 0
			var healed []byte
			r := startStartupReconcile(startupReconcileDeps{
				wait:     func(context.Context, time.Duration) bool { return true },
				flush:    p.Flush,
				lastSync: store.GetLastSync,
				restart: func(context.Context) ([]byte, error) {
					restarts++
					var err error
					healed, err = os.ReadFile(path)
					return nil, err
				},
				discard: func(context.Context) error { return nil },
			})
			<-r.done
			r.Stop()
			if restarts != 1 {
				t.Fatalf("heal restart calls = %d, want 1", restarts)
			}
			var cfg struct {
				Inbounds []struct{ Settings struct{ Clients []User } }
				Routing  struct {
					Rules []struct{ OutboundTag string }
				}
			}
			if err := json.Unmarshal(healed, &cfg); err != nil {
				t.Fatal(err)
			}
			if len(cfg.Inbounds) != 1 || len(cfg.Inbounds[0].Settings.Clients) != 2 || len(cfg.Routing.Rules) != 1 || cfg.Routing.Rules[0].OutboundTag != "setup-new" {
				t.Fatalf("unexpected startup MAIN: %s", healed)
			}
			for _, u := range cfg.Inbounds[0].Settings.Clients {
				if u.Email == "removed@example.invalid" && u.ID == restoredID {
					return
				}
			}
			t.Fatalf("removed named client not restored from users.json at heal: %s", healed)
		})
	}
}

func TestStartupProtectedShutdownExitStatus(t *testing.T) {
	if flag := os.Getenv("C3_TEST_SHUTDOWN_CHILD"); flag != "" {
		p, path := protectedMainFixture(t)
		if flag == "off" {
			p.mainLockDir = ""
		}
		if err := os.WriteFile(path, []byte(`{`), 0640); err != nil {
			t.Fatal(err)
		}
		go p.run()
		if stopAgentPersistence(p.store, p) {
			os.Exit(1)
		}
		return
	}
	for _, flag := range []string{"on", "off"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestStartupProtectedShutdownExitStatus$")
		cmd.Env = append(os.Environ(), "C3_TEST_SHUTDOWN_CHILD="+flag)
		out, err := cmd.CombinedOutput()
		if !bytes.Contains(out, []byte("Final flush:")) {
			t.Fatalf("missing final refusal: %v %s", err, out)
		}
		if flag == "on" {
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Fatalf("protected STOP exit: %v %s", err, out)
			}
		} else if err != nil {
			t.Fatalf("stock STOP exit: %v %s", err, out)
		}
	}
}

func TestStartupProtectedFinalFlushWaitsPastOrdinaryBudget(t *testing.T) {
	p, path := protectedMainFixture(t)
	lock, err := openMainDir(p.mainLockDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	go p.run()
	done := make(chan bool, 1)
	go func() { done <- stopAgentPersistence(p.store, p) }()
	select {
	case <-done:
		t.Fatal("final flush gave up within the ordinary lock budget")
	case <-time.After(1250 * time.Millisecond):
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	select {
	case failed := <-done:
		if failed {
			t.Fatal("protected STOP failed after release")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("final flush did not complete after release")
	}
	assertProtectedPostimage(t, path, "exit-a")
}
