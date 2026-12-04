package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestGuardedClientApplyPreservesAgentReconciliation(t *testing.T) {
	const boot = `{"inbounds":[{"tag":"clients","port":21443,"protocol":"vless","streamSettings":{"security":"reality","realitySettings":{"serverNames":["new-cover.fixture.invalid"]}},"settings":{"clients":[{"id":"fixture-id","email":"fixture-user","level":0,"flow":"xtls-rprx-vision"}]}},{"tag":"relay-l2tp-fixture","protocol":"dokodemo-door","port":12345,"settings":{"followRedirect":true}}]}`
	dir := t.TempDir()
	cfg := &Config{DataDir: dir, Inbounds: []InboundEntry{{Tag: "clients", Flow: "xtls-rprx-vision"}}}
	s := NewUserStore(cfg)
	path := filepath.Join(dir, "config.json")
	for name, text := range map[string]string{path: boot, s.filePath: `{"users":[{"id":"fixture-id","email":"fixture-user"}]}`} {
		if err := os.WriteFile(name, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	p := NewConfigPersister(path, cfg.Inbounds, s)
	if err := s.Load(p.checkEmptyStore); err != nil {
		t.Fatal(err)
	}
	go p.run()
	defer s.Stop()
	defer p.Stop()

	if restarted := reconcileNow(t, s, p); restarted != 0 {
		t.Fatalf("matching clients requested %d startup heals", restarted)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != boot {
		t.Fatalf("unchanged identity/flow did not preserve the exact Apply image: %v", err)
	}

	// Drive real reconciliation from a boot image lacking the managed roster.
	// Only that roster should be rewritten; the SNI and PPP listener survive.
	var image struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal([]byte(boot), &image); err != nil {
		t.Fatal(err)
	}
	image.Inbounds[0]["settings"].(map[string]any)["clients"] = []any{}
	missing, err := json.Marshal(image)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, missing, 0600); err != nil {
		t.Fatal(err)
	}
	if restarted := reconcileNow(t, s, p); restarted != 1 {
		t.Fatalf("missing roster requested %d startup heals, want 1", restarted)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var expected, actual any
	if json.Unmarshal([]byte(boot), &expected) != nil || json.Unmarshal(got, &actual) != nil {
		t.Fatal("bad fixture JSON")
	}
	wantBytes, _ := json.Marshal(expected)
	gotBytes, _ := json.Marshal(actual)
	if string(wantBytes) != string(gotBytes) {
		t.Fatal("startup reconciliation did not restore the exact approved settings and subscriber roster")
	}
}
