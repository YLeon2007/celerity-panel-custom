package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/protocol"
)

// The sink blocks at the actual write boundary, not at a mocked timer or handler.
func TestConfigPersisterStopWaitsForInFlightWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"inbounds":[{"tag":"managed","settings":{"clients":[]}}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	store := NewUserStore(&Config{DataDir: t.TempDir()})
	store.Add(&User{ID: "first", Email: "first@example.org"})
	p := NewConfigPersister(path, []InboundEntry{{Tag: "managed"}}, store)
	entered := make(chan struct{})
	release := make(chan struct{})
	var writes atomic.Int32
	p.writeFile = func(path string, data []byte) error {
		writes.Add(1)
		close(entered)
		<-release
		return atomicWriteFile(path, data)
	}
	go p.run()
	flushed := make(chan error, 1)
	go func() { _, err := p.Flush(); flushed <- err }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("flush did not reach write sink")
	}
	stopped := make(chan error, 1)
	go func() { stopped <- p.Stop() }()
	select {
	case err := <-stopped:
		t.Fatalf("Stop acknowledged while the write was still blocked: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-flushed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("flush did not finish")
	}
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Stop did not finish")
	}
	store.Add(&User{ID: "second", Email: "second@example.org"})
	p.MarkDirty()
	if _, err := p.Flush(); err != errPersisterStopped {
		t.Fatalf("Flush after Stop: got %v, want stopped", err)
	}
	if got := writes.Load(); got != 1 {
		t.Fatalf("write after Stop acknowledgement: %d writes", got)
	}
}

func TestConfigPersisterStopDrainsPendingDebounceBeforeAcknowledging(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"inbounds":[{"tag":"managed","settings":{"clients":[]}}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	store := NewUserStore(&Config{DataDir: t.TempDir()})
	store.Add(&User{ID: "pending", Email: "pending@example.org"})
	p := NewConfigPersister(path, []InboundEntry{{Tag: "managed"}}, store)
	p.debounce = time.Hour // the debounce timer cannot fire during this test
	entered := make(chan struct{})
	release := make(chan struct{})
	p.writeFile = func(path string, data []byte) error {
		close(entered)
		<-release
		return atomicWriteFile(path, data)
	}
	go p.run()
	p.MarkDirty()
	stopped := make(chan error, 1)
	go func() { stopped <- p.Stop() }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop discarded a pending debounced change")
	}
	select {
	case err := <-stopped:
		t.Fatalf("Stop acknowledged before pending write finished: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Stop did not finish")
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(data, []byte("pending@example.org")) {
		t.Fatalf("pending change not durable after Stop: data=%s err=%v", data, err)
	}
	if err := p.Stop(); err != nil {
		t.Fatalf("repeated Stop: %v", err)
	}
}

const oldMain = `{"inbounds":[{"tag":"managed","protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"fixture@example.invalid","level":8,"extension":"retain"},{"id":"33333333-3333-4333-8333-333333333333","anonymousExtension":17}],"other":1.234567890123456789}}],"routing":{"rules":[{"type":"field","inboundTag":["managed"],"outboundTag":"exit-a"}]},"foreignNumber":9007199254740993}`
const oldUUID = "11111111-1111-4111-8111-111111111111"
const newUUID = "22222222-2222-4222-8222-222222222222"

func protectedMainFixture(t *testing.T) (*ConfigPersister, string) {
	t.Helper()
	t.Setenv("C3_MAIN_WRITER_PROTECTED", "1")
	root := t.TempDir()
	dir, lock := filepath.Join(root, "xray"), filepath.Join(root, "system")
	for _, path := range []string{dir, lock} {
		if err := os.Mkdir(path, 0750); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0750); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(oldMain), 0640); err != nil {
		t.Fatal(err)
	}
	store := NewUserStore(&Config{DataDir: root})
	store.Add(&User{ID: oldUUID, Email: "fixture@example.invalid"})
	p := NewConfigPersister(path, []InboundEntry{{Tag: "managed"}}, store)
	if p.mainLockDir != mainWriterDir {
		t.Fatal("explicit enable did not select the shared writer directory")
	}
	p.mainLockDir = lock
	if _, err := p.Flush(); err != nil {
		t.Fatal("initial roster is not confirmed", err)
	}
	store.Add(&User{ID: newUUID, Email: "fixture@example.invalid"})
	return p, path
}

func mustMain(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func assertProtectedPostimage(t *testing.T, path, route string) {
	t.Helper()
	raw := mustMain(t, path)
	root, err := decodeMain(raw)
	if err != nil {
		t.Fatal(err)
	}
	ib := root["inbounds"].([]any)[0].(map[string]any)
	settings := ib["settings"].(map[string]any)
	clients := settings["clients"].([]any)
	if len(clients) != 2 || clients[0].(map[string]any)["id"] != newUUID ||
		clients[0].(map[string]any)["extension"] != "retain" || clients[0].(map[string]any)["level"] != json.Number("8") ||
		clients[1].(map[string]any)["anonymousExtension"] != json.Number("17") ||
		settings["other"] != json.Number("1.234567890123456789") || root["foreignNumber"] != json.Number("9007199254740993") ||
		root["routing"].(map[string]any)["rules"].([]any)[0].(map[string]any)["outboundTag"] != route {
		t.Fatal("lost a fresh UUID, an anonymous client, precision, or the winning route")
	}
}

func TestProtectedMainRequiresExplicitInboundContract(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	for _, row := range []struct {
		flag, body string
		allowed    bool
	}{
		{"1", `{"inbound_tag":"legacy"}`, false},
		{"1", `{"inbounds":[{"tag":"same"},{"tag":"same"}]}`, false},
		{"1", `{"inbounds":[{"tag":"managed","flow":""}]}`, true},
		{"0", `{"inbound_tag":"legacy"}`, true},
	} {
		t.Setenv("C3_MAIN_WRITER_PROTECTED", row.flag)
		if err := os.WriteFile(path, []byte(row.body), 0600); err != nil {
			t.Fatal(err)
		}
		if cfg, err := LoadConfig(path); (err == nil) != row.allowed || (row.allowed && len(cfg.Inbounds) != 1) {
			t.Fatalf("unexpected inbound contract result for %q %s: %v", row.flag, row.body, err)
		}
	}
}

func TestProtectedMainLegacyStopDoesNotTakeG(t *testing.T) {
	for _, flag := range []string{"", "0"} {
		t.Run("flag="+flag, func(t *testing.T) {
			_, path := protectedMainFixture(t)
			lock, err := openMainDir(filepath.Join(filepath.Dir(filepath.Dir(path)), "system"))
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			t.Setenv("C3_MAIN_WRITER_PROTECTED", flag)
			store := NewUserStore(&Config{DataDir: t.TempDir()})
			store.Add(&User{ID: newUUID, Email: "fixture@example.invalid"})
			p := NewConfigPersister(path, []InboundEntry{{Tag: "managed"}}, store)
			if p.mainLockDir != "" {
				t.Fatal("Legacy opted in without explicit 1")
			}
			go p.run()
			done := make(chan error, 1)
			go func() { done <- p.Stop() }()
			select {
			case err := <-done:
				if err != nil || !bytes.Contains(mustMain(t, path), []byte(newUUID)) {
					t.Fatalf("legacy final persistence did not complete under held G: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("old STOP waits for a G that it already holds")
			}
		})
	}
}

func TestProtectedMainRefusesAmbiguousAndForeign(t *testing.T) {
	for name, bad := range map[string]string{
		"duplicate JSON key":   strings.Replace(oldMain, `"other":`, `"other":false,"other":`, 1),
		"missing managed tag":  strings.Replace(oldMain, `"tag":"managed"`, `"tag":"other"`, 1),
		"foreign protocol":     strings.Replace(oldMain, `"protocol":"vless"`, `"protocol":"trojan"`, 1),
		"duplicate inbound":    strings.Replace(oldMain, `"inbounds":[`, `"inbounds":[{"tag":"managed"},`, 1),
		"foreign client shape": strings.Replace(oldMain, `"clients":[`, `"clients":[true,`, 1),
		"duplicate name":       strings.Replace(oldMain, `"anonymousExtension"`, `"email":"fixture@example.invalid","anonymousExtension"`, 1),
		"trailing object":      oldMain + `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			p, path := protectedMainFixture(t)
			if err := os.WriteFile(path, []byte(bad), 0640); err != nil {
				t.Fatal(err)
			}
			if _, err := p.Flush(); !errors.Is(err, errForeignMain) {
				t.Fatalf("expected foreign MAIN refusal, got %v", err)
			}
			if string(mustMain(t, path)) != bad {
				t.Fatal("ambiguous bytes overwritten")
			}
		})
	}
	t.Run("foreign writer between stage and replace", func(t *testing.T) {
		p, path := protectedMainFixture(t)
		foreign := []byte(strings.Replace(oldMain, "exit-a", "foreign", 1))
		p.syncMain = func(f *os.File) error {
			if err := f.Sync(); err != nil {
				return err
			}
			return os.WriteFile(path, foreign, 0640)
		}
		if _, err := p.Flush(); !errors.Is(err, errForeignMain) {
			t.Fatalf("stale preimage accepted: %v", err)
		}
		if !bytes.Equal(mustMain(t, path), foreign) {
			t.Fatal("foreign route overwritten")
		}
	})
}

func TestProtectedMainRefusesAmbiguousFieldOnFirstRead(t *testing.T) {
	for _, key := range []string{"inbounds", "tag", "protocol", "settings", "clients", "id", "email", "flow"} {
		t.Run(key, func(t *testing.T) {
			p, path := protectedMainFixture(t)
			raw := strings.Replace(oldMain, `"level":8`, `"flow":"","level":8`, 1)
			bad := strings.Replace(raw, `"`+key+`":`, `"`+strings.ToUpper(key)+`":`, 1)
			if bad == raw {
				t.Fatalf("fixture did not replace %s", key)
			}
			if err := os.WriteFile(path, []byte(bad), 0640); err != nil {
				t.Fatal(err)
			}
			if _, err := p.Flush(); !errors.Is(err, errForeignMain) || string(mustMain(t, path)) != bad {
				t.Fatalf("case-insensitive alias was accepted: %v", err)
			}
		})
	}
}

func TestProtectedMainLegalChangeAndSync(t *testing.T) {
	p, path := protectedMainFixture(t)
	const removed = "removed@example.invalid"
	const fixture = "fixture@example.invalid"
	const removedID = "44444444-4444-4444-8444-444444444444"
	p.store.Add(&User{ID: oldUUID, Email: fixture})
	p.store.Add(&User{ID: removedID, Email: removed})
	if _, err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	// Setup owns the changed listener and initial panel snapshot; it can drop
	// an old name or install another UUID before the agent's next snapshot.
	changed := strings.Replace(oldMain, `"settings":`, `"port":8443,"settings":`, 1)
	changed = strings.Replace(changed, "exit-a", "exit-b", 1)
	changed = strings.Replace(changed, oldUUID, "99999999-9999-4999-8999-999999999999", 1)
	if err := os.WriteFile(path, []byte(changed), 0640); err != nil {
		t.Fatal(err)
	}
	a, fake := recoveryTestAPI(p.store, p)
	fake.live["managed"] = map[string]*protocol.User{fixture: recoveryTestUser(fixture, oldUUID, ""), removed: recoveryTestUser(removed, removedID, "")}
	go p.run()
	t.Cleanup(func() { _ = p.store.Stop(); _ = p.Stop() })
	w := recoveryRequest(a, strings.NewReader(`{"users":[{"id":"`+newUUID+`","email":"`+fixture+`"}]}`))
	if w.Code != 200 || fake.live["managed"][removed] != nil {
		t.Fatalf("/sync removal failed: %d %s", w.Code, w.Body)
	}
	if _, err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	assertProtectedPostimage(t, path, "exit-b")
	raw := mustMain(t, path)
	if !bytes.Contains(raw, []byte(`"port": 8443`)) || bytes.Contains(raw, []byte(removed)) || bytes.Contains(raw, []byte(oldUUID)) {
		t.Fatalf("stale named roster or changed listener lost: %s", raw)
	}
}

func TestProtectedMainNoStartupGateHeldWhileWaitingForG(t *testing.T) {
	p, path := protectedMainFixture(t)
	lock, err := openMainDir(p.mainLockDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if p.mainLockWait != time.Second {
		t.Fatal("ordinary writer budget is not 1 second")
	}
	if err := os.WriteFile(path, []byte(`{"inbounds":[{"tag":"managed","protocol":"vless","settings":{"clients":[]}}]}`), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.store.filePath, []byte(`{"users":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.store.Load(p.checkEmptyStore); err != nil {
		t.Fatalf("empty load tried to take G: %v", err)
	}
	if err := p.store.Save(); err != nil {
		t.Fatalf("empty save tried to take G: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, e := p.Flush(); done <- e }()
	deadline := time.Now().Add(500 * time.Millisecond)
	for p.mu.TryLock() {
		p.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("flush never entered")
		}
		time.Sleep(time.Millisecond)
	}
	if !p.store.startupMu.TryLock() {
		t.Fatal("waiting for G held startupMu")
	}
	p.store.startupMu.Unlock()
	a, fake := recoveryTestAPI(p.store, p)
	fake.live["managed"] = map[string]*protocol.User{}
	api := make(chan int, 1)
	go func() { api <- recoveryRequest(a, strings.NewReader(`{"users":[]}`)).Code }()
	select {
	case status := <-api:
		if status != 200 {
			t.Fatalf("/sync got %d", status)
		}
	case <-time.After(350 * time.Millisecond):
		t.Fatal("G wait blocked /sync")
	}
	if e := <-done; !errors.Is(e, errMainLockBusy) {
		t.Fatalf("ordinary admission: %v", e)
	}
	if err := p.store.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestProtectedMainRetryOnlyWriterContention(t *testing.T) {
	p, path := protectedMainFixture(t)
	lock, err := openMainDir(p.mainLockDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	p.mainLockWait = 30 * time.Millisecond
	if _, err := p.Flush(); !errors.Is(err, errMainLockBusy) {
		t.Fatalf("expected pre-effect contention: %v", err)
	}
	p.debounce = 20 * time.Millisecond
	go p.run()
	t.Cleanup(func() { _ = p.Stop() })
	p.MarkDirty()
	time.Sleep(150 * time.Millisecond)
	if string(mustMain(t, path)) != oldMain {
		t.Fatal("published while writer held G")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for !bytes.Contains(mustMain(t, path), []byte(newUUID)) {
		if !time.Now().Before(deadline) {
			t.Fatal("after G released the only scheduled mutation remained off disk")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestProtectedMainRestartWhenGIsHeld(t *testing.T) {
	for _, protected := range []bool{true, false} {
		name := "legacy"
		if protected {
			name = "protected"
		}
		t.Run(name, func(t *testing.T) {
			p, file := protectedMainFixture(t)
			lock := p.mainLockDir
			if !protected {
				p.mainLockDir = ""
			}
			p.mainLockWait = 30 * time.Millisecond
			fd, err := os.Open(lock)
			if err != nil {
				t.Fatal(err)
			}
			defer fd.Close()
			if err := syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			tools := t.TempDir()
			marker := filepath.Join(tools, "restart")
			t.Setenv("PATH", tools)
			t.Setenv("TEST_RESTART_MARKER", marker)
			if err := os.WriteFile(filepath.Join(tools, "systemctl"), []byte("#!/bin/sh\nprintf '%s' \"$*\" > \"$TEST_RESTART_MARKER\"\n"), 0755); err != nil {
				t.Fatal(err)
			}
			before := mustMain(t, file)
			w := httptest.NewRecorder()
			(&API{userStore: p.store, persister: p}).handleRestart(w, httptest.NewRequest(http.MethodPost, "/restart", nil))
			if protected {
				if w.Code != http.StatusServiceUnavailable || !bytes.Equal(before, mustMain(t, file)) {
					t.Fatalf("protected flush did not refuse before restart: %d %s", w.Code, w.Body)
				}
				if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("protected request reached systemctl")
				}
			} else if w.Code != http.StatusOK || string(mustMain(t, marker)) != "restart xray" || bytes.Equal(before, mustMain(t, file)) {
				t.Fatalf("legacy request did not flush and restart: %d %s", w.Code, w.Body)
			}
		})
	}
}

// Run by the isolated Node Setup fixture at its manager's START boundary.
// The fixtures model systemd/Xray but this reads the real published files and
// executes the production UserStore startup load and ConfigPersister flush.
func TestProtectedMainSetupFirstFlush(t *testing.T) {
	path := os.Getenv("C3_SETUP_FIXTURE_MAIN")
	if path == "" {
		t.Skip("requires offline composed Setup fixture")
	}
	t.Setenv("C3_MAIN_WRITER_PROTECTED", "1")
	cfg, err := LoadConfig(os.Getenv("C3_SETUP_FIXTURE_AGENT_CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DataDir != "/var/lib/cc-agent" {
		t.Fatal("unexpected data_dir in Setup postimage")
	}
	cfg.DataDir = os.Getenv("C3_SETUP_FIXTURE_USERS_DIR")
	store := NewUserStore(cfg)
	p := NewConfigPersister(path, cfg.Inbounds, store)
	p.mainLockDir = os.Getenv("C3_SETUP_FIXTURE_G")
	before := mustMain(t, path)
	if err := store.Load(p.checkEmptyStore); err != nil {
		t.Fatal(err)
	}
	changed, err := p.Flush()
	if err != nil || changed || !bytes.Equal(before, mustMain(t, path)) {
		t.Fatalf("first protected flush changed MAIN or failed: changed=%v err=%v", changed, err)
	}
}

func TestProtectedMainDurability(t *testing.T) {
	for name, injection := range map[string]error{"fsync error": syscall.EIO, "no space": syscall.ENOSPC} {
		t.Run(name, func(t *testing.T) {
			p, path := protectedMainFixture(t)
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			p.syncMain = func(f *os.File) error {
				if err := f.Sync(); err != nil {
					return err
				}
				return injection
			}
			if _, err := p.Flush(); !errors.Is(err, injection) {
				t.Fatalf("sync failure not propagated: %v", err)
			}
			after, err := os.Stat(path)
			if err != nil || !os.SameFile(before, after) || string(mustMain(t, path)) != oldMain {
				t.Fatal("pre-rename failure published")
			}
			if stages, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".config.agent-*")); err != nil || len(stages) != 0 {
				t.Fatal("stage not cleaned")
			}
			p.syncMain = (*os.File).Sync
			if armed, err := p.Flush(); err != nil || armed {
				t.Fatalf("controlled retry failed or armed startup heal: %t %v", armed, err)
			}
			assertProtectedPostimage(t, path, "exit-a")
			after, err = os.Stat(path)
			if err != nil || os.SameFile(before, after) || after.Mode() != before.Mode() ||
				after.Sys().(*syscall.Stat_t).Uid != before.Sys().(*syscall.Stat_t).Uid || after.Sys().(*syscall.Stat_t).Gid != before.Sys().(*syscall.Stat_t).Gid {
				t.Fatal("atomic replace or mode/owner preservation failed")
			}
		})
	}
	t.Run("after real rename, before directory durability", func(t *testing.T) {
		p, path := protectedMainFixture(t)
		p.syncMain = func(f *os.File) error {
			info, err := f.Stat()
			if err != nil {
				return err
			}
			if info.IsDir() {
				assertProtectedPostimage(t, path, "exit-a")
				return syscall.EIO
			}
			return f.Sync()
		}
		if _, err := p.Flush(); !errors.Is(err, errMainOutcome) {
			t.Fatalf("lost post-rename outcome: %v", err)
		}
		before := mustMain(t, path)
		p.syncMain = (*os.File).Sync
		p.store.Add(&User{ID: "44444444-4444-4444-8444-444444444444", Email: "other@example.invalid"})
		if _, err := p.Flush(); !errors.Is(err, errMainOutcome) {
			t.Fatalf("unknown publication replayed: %v", err)
		}
		if !bytes.Equal(mustMain(t, path), before) {
			t.Fatal("unknown image changed")
		}
	})
}
