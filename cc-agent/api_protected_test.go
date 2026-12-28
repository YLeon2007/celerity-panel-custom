package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	command "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/vless"
	"google.golang.org/grpc"
	"google.golang.org/grpc/encoding"
)

// Model the HandlerService on the agent module's actual VLESS validator.
// Round-trip GetInboundUsers with gRPC's protobuf codec, since a nil repeated
// message on the server comes back as a non-nil zero User on the client.
type protectedAPIProxyman struct {
	command.HandlerServiceClient
	mu          sync.Mutex
	live        map[string]*vless.MemoryValidator
	calls       []string
	beforeAlter func()
	readFault   func(*command.GetInboundUserRequest) (*command.GetInboundUserResponse, error)
	removeFault func(tag, email string) error
}

func (f *protectedAPIProxyman) GetInboundUsers(_ context.Context, req *command.GetInboundUserRequest, _ ...grpc.CallOption) (*command.GetInboundUserResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "read:"+req.Tag+":"+req.Email)
	if f.readFault != nil {
		if resp, err := f.readFault(req); resp != nil || err != nil {
			if err != nil {
				return nil, err
			}
			return wireProtectedUsers(resp)
		}
	}
	validator := f.live[req.Tag]
	if validator == nil {
		return nil, fmt.Errorf("inbound %q not found", req.Tag)
	}
	resp := &command.GetInboundUserResponse{}
	if req.Email != "" {
		resp.Users = []*protocol.User{protocol.ToProtoUser(validator.GetByEmail(req.Email))}
	} else {
		for _, u := range validator.GetAll() {
			resp.Users = append(resp.Users, protocol.ToProtoUser(u))
		}
	}
	return wireProtectedUsers(resp)
}

func wireProtectedUsers(resp *command.GetInboundUserResponse) (*command.GetInboundUserResponse, error) {
	codec := encoding.GetCodecV2("proto")
	data, err := codec.Marshal(resp)
	if err != nil {
		return nil, err
	}
	defer data.Free()
	out := new(command.GetInboundUserResponse)
	return out, codec.Unmarshal(data, out)
}

func (f *protectedAPIProxyman) AlterInbound(_ context.Context, req *command.AlterInboundRequest, _ ...grpc.CallOption) (*command.AlterInboundResponse, error) {
	if f.beforeAlter != nil {
		f.beforeAlter()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	validator := f.live[req.Tag]
	if validator == nil {
		return nil, fmt.Errorf("inbound %q not found", req.Tag)
	}
	op, err := req.Operation.GetInstance()
	if err != nil {
		return nil, err
	}
	switch op := op.(type) {
	case *command.RemoveUserOperation:
		f.calls = append(f.calls, "remove:"+req.Tag+":"+op.Email)
		if f.removeFault != nil {
			if err := f.removeFault(req.Tag, op.Email); err != nil {
				return nil, err
			}
		}
		err = validator.Del(op.Email)
	case *command.AddUserOperation:
		f.calls = append(f.calls, "add:"+req.Tag+":"+op.User.Email)
		u, err := op.User.ToMemoryUser()
		if err != nil {
			return nil, err
		}
		return &command.AlterInboundResponse{}, validator.Add(u)
	default:
		return nil, errors.New("unsupported operation")
	}
	return &command.AlterInboundResponse{}, err
}

func (f *protectedAPIProxyman) seed(t *testing.T, tag, email, id string) {
	t.Helper()
	u, err := recoveryTestUser(email, id, "").ToMemoryUser()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.live[tag].Add(u); err != nil {
		t.Fatal(err)
	}
}

func protectedAPIFixture(t *testing.T, enabled bool, main, disk string, live []*User, extra ...InboundEntry) (*API, *http.ServeMux, *protectedAPIProxyman) {
	t.Helper()
	mode := "0"
	if enabled {
		mode = "1"
	}
	t.Setenv("C3_MAIN_WRITER_PROTECTED", mode)
	root := t.TempDir()
	if err := os.Chmod(root, 0750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "config.json")
	cfg := &Config{Token: "fixture", DataDir: root, Inbounds: append([]InboundEntry{{Tag: "managed"}}, extra...)}
	s := NewUserStore(cfg)
	p := NewConfigPersister(path, cfg.Inbounds, s)
	if enabled {
		p.mainLockDir = root
	}
	for path, text := range map[string]string{path: main, s.filePath: disk} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f := &protectedAPIProxyman{live: make(map[string]*vless.MemoryValidator)}
	for _, ib := range cfg.Inbounds {
		f.live[ib.Tag] = new(vless.MemoryValidator)
	}
	for _, u := range live {
		f.seed(t, "managed", u.Email, u.ID)
	}
	a := &API{cfg: cfg, userStore: s, persister: p, xrayClient: &XrayClient{proxyman: f, inbounds: cfg.Inbounds}}
	mux := http.NewServeMux()
	a.RegisterRoutes(mux)
	t.Cleanup(func() { _ = s.Stop() }) // joins any HTTP saves; no background config writer is started here
	return a, mux, f
}

func protectedAPIRequest(mux *http.ServeMux, method, path, text string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(text))
	r.Header.Set("Authorization", "Bearer fixture")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

const protectedEmptyMarker = `{"users":[],"lastSync":"2026-12-26T00:00:00Z","panelConfirmedEmpty":true}`
const protectedMainA = `{"inbounds":[{"tag":"managed","protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"a"},{"id":"33333333-3333-4333-8333-333333333333","extra":17}]}},{"tag":"peer","protocol":"vless","settings":{"clients":[{"id":"77777777-7777-4777-8777-777777777777","email":"peer"}]}}],"routing":{"rules":[{"type":"field","inboundTag":["managed"],"outboundTag":"old-route"}]}}`

func TestStep2a8EmptyRefusalQueuedDeltas(t *testing.T) {
	a, mux, f := protectedAPIFixture(t, true, protectedMainA, protectedEmptyMarker, []*User{{ID: oldUUID, Email: "a"}})
	if err := a.userStore.Load(a.persister.checkEmptyStore); err != nil || a.userStore.needsFullSync() {
		t.Fatalf("panel-confirmed empty snapshot entered recovery: %v", err)
	}
	// Code 47: Xray still serves the old image after the agent flushed MAIN.
	if _, err := a.persister.Flush(); err != nil {
		t.Fatal(err)
	}
	wantEmpty := strings.Replace(protectedMainA, `{"id":"`+oldUUID+`","email":"a"},`, "", 1)
	assertProtectedAPIJSON(t, a.persister.path, wantEmpty)
	assertProtectedAPIJSON(t, a.userStore.filePath, `{"users":[],"lastSync":"2026-12-26T00:00:00Z"}`)
	if f.live["managed"].GetByEmail("a") == nil {
		t.Fatal("fixture lost the intentionally stale live user")
	}
	if w := protectedAPIRequest(mux, "POST", "/users", `{"id":"`+newUUID+`","email":"late"}`); w.Code != 200 || w.Body.String() != "{\"status\":\"ok\"}\n" {
		t.Fatalf("queued POST late: %d %s", w.Code, w.Body)
	}
	if w := protectedAPIRequest(mux, "DELETE", "/users/a", ""); w.Code != 200 || w.Body.String() != "{\"status\":\"ok\"}\n" {
		t.Fatalf("queued DELETE a: %d %s", w.Code, w.Body)
	}
	if f.live["managed"].GetByEmail("a") != nil || f.live["managed"].GetByEmail("late") == nil {
		t.Fatalf("runtime diverges after queued deltas: %v", f.calls)
	}
	if _, err := a.persister.Flush(); err != nil {
		t.Fatal(err)
	}
	wantLate := strings.Replace(wantEmpty, `"extra":17}]`, `"extra":17},{"email":"late","id":"`+newUUID+`","level":0}]`, 1)
	assertProtectedAPIJSON(t, a.persister.path, wantLate)
	if err := a.userStore.Stop(); err != nil {
		t.Fatal(err)
	}
	var pd persistedData
	if err := json.Unmarshal(mustMain(t, a.userStore.filePath), &pd); err != nil || len(pd.Users) != 1 || pd.Users[0].Email != "late" || pd.Users[0].ID != newUUID {
		t.Fatalf("queued changes missing from users.json: %+v %v", pd.Users, err)
	}
}

func assertProtectedAPIJSON(t *testing.T, path, want string) {
	t.Helper()
	var values [2]any
	actual := mustMain(t, path)
	for i, data := range [][]byte{actual, []byte(want)} {
		d := json.NewDecoder(bytes.NewReader(data))
		d.UseNumber()
		if err := d.Decode(&values[i]); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(values[0], values[1]) {
		t.Fatalf("unexpected %s:\n%s\nwant %s", filepath.Base(path), actual, want)
	}
}

func TestStep2a9DeleteRequiresExactLiveSpelling(t *testing.T) {
	for _, tc := range []struct {
		name, disk, live, request string
		protected, remove         bool
	}{
		{"absent-store-exact-live", "", "a", "a", true, true},
		{"absent-store-folded-live", "", "a", "A", true, false},
		{"folded-store-exact-live", "a", "A", "A", true, true},
		{"folded-store-folded-live", "a", "a", "A", true, false},
		{"exact-store-folded-live", "A", "a", "A", true, false},
		{"legacy-folded-remove", "a", "a", "A", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			disk := protectedEmptyMarker
			if tc.disk != "" {
				disk = fmt.Sprintf(`{"users":[{"id":%q,"email":%q}]}`, oldUUID, tc.disk)
			}
			a, mux, f := protectedAPIFixture(t, tc.protected, protectedMainA, disk, []*User{{ID: oldUUID, Email: tc.live}})
			// No startup conflict in this test; the live/index divergence is
			// intentional and must be handled per spelling, not per fold key.
			if err := a.userStore.Load(func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			w := protectedAPIRequest(mux, "DELETE", "/users/"+url.PathEscape(tc.request), "")
			var want []string
			if tc.protected {
				want = append(want, "read:managed:"+tc.request)
			}
			if tc.remove {
				want = append(want, "remove:managed:"+tc.request)
			}
			remaining := f.live["managed"].GetByEmail(tc.live) != nil
			if w.Code != 200 || remaining == tc.remove || !reflect.DeepEqual(f.calls, want) {
				t.Fatalf("DELETE %q: %d %s RPC=%v remaining=%v", tc.request, w.Code, w.Body, f.calls, remaining)
			}
		})
	}
}

func TestStep2a8DeleteChecksEachManagedInbound(t *testing.T) {
	a, mux, f := protectedAPIFixture(t, true, protectedMainA, protectedEmptyMarker, []*User{{ID: oldUUID, Email: "a"}}, InboundEntry{Tag: "second"}, InboundEntry{Tag: "absent"})
	if err := a.userStore.Load(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	f.seed(t, "second", "A", oldUUID)
	w := protectedAPIRequest(mux, "DELETE", "/users/a", "")
	want := []string{"read:managed:a", "remove:managed:a", "read:second:a", "read:absent:a"}
	if live := f.live["second"].GetByEmail("a"); w.Code != 200 || !reflect.DeepEqual(f.calls, want) || f.live["managed"].GetByEmail("a") != nil || live == nil || live.Email != "A" {
		t.Fatalf("DELETE did not isolate exact spelling per inbound: %d %s RPC=%v", w.Code, w.Body, f.calls)
	}
}

func TestStep2a8EmptyMarkerScope(t *testing.T) {
	for _, tc := range []struct {
		name, disk                       string
		protected, authoritative, called bool
	}{
		{"missing", `{"users":[]}`, true, false, true},
		{"false", `{"users":[],"panelConfirmedEmpty":false}`, true, false, true},
		{"string", `{"users":[],"panelConfirmedEmpty":"true"}`, true, false, true},
		{"other-key", `{"users":[],"PanelConfirmedEmpty":true}`, true, false, true},
		{"ordinary", protectedEmptyMarker, false, false, true},
		{"not-an-array", `{"users":null,"panelConfirmedEmpty":true}`, true, false, false},
		{"nonempty", `{"users":[{"id":"` + oldUUID + `","email":"a"}],"panelConfirmedEmpty":true}`, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, mux, _ := protectedAPIFixture(t, tc.protected, protectedMainA, tc.disk, nil)
			var called bool
			err := a.userStore.Load(func() error {
				called = true
				return a.persister.checkEmptyStore()
			})
			if called != tc.called || (err == nil) != tc.authoritative || a.userStore.needsFullSync() == tc.authoritative {
				t.Fatalf("Load: err=%v invoked check=%t awaiting=%t", err, called, a.userStore.needsFullSync())
			}
			if tc.authoritative {
				if _, err := a.persister.Flush(); err != nil || string(mustMain(t, a.userStore.filePath)) != tc.disk {
					t.Fatal("marker on nonempty snapshot triggered cleanup", err)
				}
			} else if w := protectedAPIRequest(mux, "DELETE", "/users/a", ""); w.Code != 503 {
				t.Fatalf("unconfirmed boot admitted DELETE: %d %s", w.Code, w.Body)
			}
		})
	}
}

func TestStep2a8EmptyMarkerUnchangedFlushAndCleanupFault(t *testing.T) {
	main := strings.Replace(protectedMainA, `{"id":"`+oldUUID+`","email":"a"},`, "", 1)
	for _, scenario := range []string{"unchanged", "cleanup-fault", "failed-main-flush", "early-save"} {
		t.Run(scenario, func(t *testing.T) {
			before := main
			if scenario == "failed-main-flush" {
				before = protectedMainA
			}
			a, mux, f := protectedAPIFixture(t, true, before, protectedEmptyMarker, nil)
			if err := a.userStore.Load(a.persister.checkEmptyStore); err != nil {
				t.Fatal(err)
			}
			write := a.userStore.writeFile
			writes := 0
			a.userStore.writeFile = func(path string, data []byte) error {
				writes++
				if scenario == "cleanup-fault" && writes == 1 {
					return errors.New("injected users.json cleanup failure")
				}
				return write(path, data)
			}
			if scenario == "failed-main-flush" {
				syncMain := a.persister.syncMain
				a.persister.syncMain = func(*os.File) error { return errors.New("injected MAIN fsync failure") }
				if _, err := a.persister.Flush(); err == nil || writes != 0 || string(mustMain(t, a.userStore.filePath)) != protectedEmptyMarker || string(mustMain(t, a.persister.path)) != before {
					t.Fatalf("failed MAIN flush consumed marker or wrote MAIN: writes=%d err=%v", writes, err)
				}
				a.persister.syncMain = syncMain
			}
			if scenario == "early-save" {
				if err := a.userStore.Save(); err != nil || bytes.Contains(mustMain(t, a.userStore.filePath), []byte("panelConfirmedEmpty")) {
					t.Fatal("ordinary save must omit marker", err)
				}
			}
			if changed, err := a.persister.Flush(); changed || err != nil || writes != 1 {
				t.Fatalf("successful protected flush must try exactly one marker write: armed=%t err=%v writes=%d", changed, err, writes)
			}
			if scenario != "failed-main-flush" && string(mustMain(t, a.persister.path)) != main {
				t.Fatal("already converged MAIN was rewritten")
			}
			if scenario == "cleanup-fault" {
				if !bytes.Equal(mustMain(t, a.userStore.filePath), []byte(protectedEmptyMarker)) {
					t.Fatal("cleanup failure did not preserve marker bytes")
				}
				if w := protectedAPIRequest(mux, "POST", "/users", `{"id":"`+newUUID+`","email":"late"}`); w.Code != 200 || f.live["managed"].GetByEmail("late") == nil {
					t.Fatalf("cleanup failure closed admission: %d %s", w.Code, w.Body)
				}
				return // the async save is joined by the fixture
			}
			assertProtectedAPIJSON(t, a.userStore.filePath, `{"users":[],"lastSync":"2026-12-26T00:00:00Z"}`)
			if _, err := a.persister.Flush(); err != nil || writes != 1 {
				t.Fatalf("marker cleanup ran twice: writes=%d err=%v", writes, err)
			}
		})
	}
}

func TestStep2a8FoldedSnapshotAndReplacement(t *testing.T) {
	for _, names := range [][2]string{{"ivan", "Ivan"}, {"İ", "i"}, {"AΣ", "aσ"}} {
		old, next := names[0], names[1]
		t.Run(old, func(t *testing.T) {
			one := fmt.Sprintf(`{"id":%q,"email":%q}`, oldUUID, old)
			two := fmt.Sprintf(`{"id":%q,"email":%q}`, newUUID, next)
			body := `{"users":[` + one + `,` + two + `]}`
			main := strings.Replace(protectedMainA, `"email":"a"`, fmt.Sprintf(`"email":%q`, old), 1)
			a, mux, f := protectedAPIFixture(t, true, main, `{"users":[`+one+`]}`, []*User{{ID: oldUUID, Email: old}})
			if err := a.userStore.Load(a.persister.checkEmptyStore); err != nil {
				t.Fatal(err)
			}
			for _, step := range []struct {
				path, body string
				code       int
			}{{"/users", two, 409}, {"/sync", body, 400}} {
				w := protectedAPIRequest(mux, "POST", step.path, step.body)
				if w.Code != step.code || !strings.Contains(w.Body.String(), old) || !strings.Contains(w.Body.String(), next) || len(f.calls) != 0 || a.userStore.Count() != 1 {
					t.Errorf("%s must refuse both spellings before any RPC: %d %s calls=%v", step.path, w.Code, w.Body, f.calls)
				}
			}
			if t.Failed() {
				return
			}
			w := protectedAPIRequest(mux, "POST", "/sync", `{"users":[`+two+`]}`)
			var operations []string
			for _, call := range f.calls {
				if !strings.HasPrefix(call, "read:") {
					operations = append(operations, call)
				}
			}
			live := f.live["managed"].GetByEmail(next)
			if w.Code != 200 || w.Body.String() != "{\"added\":1,\"errors\":0,\"removed\":1,\"total\":1}\n" ||
				!reflect.DeepEqual(operations, []string{"remove:managed:" + old, "add:managed:" + next}) || live == nil || live.Email != next || a.userStore.List()[0].Email != next {
				t.Fatalf("case-only replacement: %d %s RPC=%v", w.Code, w.Body, f.calls)
			}
		})
	}
}

func TestStep2a8FoldedLoadAndMAINFinalGuard(t *testing.T) {
	const folded = `{"users":[{"id":"` + oldUUID + `","email":"a"},{"id":"` + newUUID + `","email":"A"}]}`
	for _, on := range []bool{false, true} {
		t.Run(fmt.Sprintf("protected=%t", on), func(t *testing.T) {
			a, mux, f := protectedAPIFixture(t, on, protectedMainA, folded, nil)
			err := a.userStore.Load(a.persister.checkEmptyStore)
			if on {
				if err == nil || !a.userStore.needsFullSync() || a.userStore.Count() != 0 {
					t.Errorf("protected store accepted folded duplicate: %v", err)
				}
				if _, err := a.persister.Flush(); err != nil || string(mustMain(t, a.persister.path)) != protectedMainA {
					t.Errorf("recovering agent touched MAIN: %v", err)
				}
				if w := protectedAPIRequest(mux, "POST", "/sync", folded); w.Code != 400 || len(f.calls) != 0 {
					t.Errorf("recovery sync reached Xray on folded duplicate: %d %s RPC=%v", w.Code, w.Body, f.calls)
				}
				go a.persister.run()
				if failed := stopAgentPersistence(a.userStore, a.persister); !failed {
					t.Fatal("changed protected exit status while awaiting /sync")
				}
			} else {
				if err != nil || a.userStore.Count() != 2 {
					t.Fatalf("legacy store rejected folded names: %v", err)
				}
				if w := protectedAPIRequest(mux, "POST", "/sync", folded); w.Code != 200 || a.userStore.Count() != 2 {
					t.Fatalf("legacy full sync changed: %d %s", w.Code, w.Body)
				}
			}
		})
	}
	t.Run("candidate not preimage", func(t *testing.T) {
		const oldClient = `{"id":"` + oldUUID + `","email":"a"}`
		const dupClient = `{"id":"` + newUUID + `","email":"A"}`
		before := strings.Replace(protectedMainA, oldClient, oldClient+","+dupClient, 1)
		a, _, _ := protectedAPIFixture(t, true, before, `{"users":[`+oldClient+`]}`, nil)
		if err := a.userStore.Load(a.persister.checkEmptyStore); err != nil {
			t.Fatal(err)
		}
		// Force an invalid internal snapshot through the final write barrier.
		a.userStore.Add(&User{ID: newUUID, Email: "A"})
		if _, err := a.persister.Flush(); err == nil || string(mustMain(t, a.persister.path)) != before {
			t.Errorf("MAIN candidate accepted folded duplicate: %v", err)
		}
		a.userStore.Remove("A")
		if _, err := a.persister.Flush(); err != nil {
			t.Fatal("folded duplicate in old MAIN blocked repair", err)
		}
		assertProtectedAPIJSON(t, a.persister.path, protectedMainA)
	})
}

func TestStep2a8ConcurrentFoldedPOST(t *testing.T) {
	for _, protected := range []bool{true, false} {
		t.Run(fmt.Sprintf("protected=%t", protected), func(t *testing.T) {
			main := strings.Replace(protectedMainA, `{"id":"`+oldUUID+`","email":"a"},`, "", 1)
			a, mux, f := protectedAPIFixture(t, protected, main, `{"users":[]}`, nil)
			if err := a.userStore.Load(func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			inRPC, release := make(chan struct{}, 2), make(chan struct{})
			var once sync.Once
			f.beforeAlter = func() {
				inRPC <- struct{}{}
				once.Do(func() { <-release })
			}
			first := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				first <- protectedAPIRequest(mux, "POST", "/users", `{"id":"`+oldUUID+`","email":"İ"}`)
			}()
			select {
			case <-inRPC:
			case <-time.After(2 * time.Second):
				close(release)
				<-first
				t.Fatal("first POST did not reach Xray")
			}
			beforeCommit := make(chan bool, 1)
			go func() {
				select {
				case <-inRPC:
					beforeCommit <- true
				case <-time.After(100 * time.Millisecond):
					beforeCommit <- false
				}
				close(release)
			}()
			second := protectedAPIRequest(mux, "POST", "/users", `{"id":"`+newUUID+`","email":"i"}`)
			one, early := <-first, <-beforeCommit
			wantSecond, wantUsers := 409, 1
			wantCalls := []string{"read:managed:İ", "add:managed:İ"}
			if !protected {
				wantSecond, wantUsers = 200, 2
				wantCalls = []string{"add:managed:i", "add:managed:İ"}
				slices.Sort(f.calls) // neither OFF request serializes the other
			}
			if one.Code != 200 || second.Code != wantSecond || early == protected || !reflect.DeepEqual(f.calls, wantCalls) || a.userStore.Count() != wantUsers {
				t.Fatalf("concurrent protected=%t: %d/%d early=%t RPC=%v store=%d", protected, one.Code, second.Code, early, f.calls, a.userStore.Count())
			}
		})
	}
}

func TestStep2a8RepeatFullSyncWithStagedStore(t *testing.T) {
	disk := `{"users":[{"id":"` + newUUID + `","email":"late"}]}`
	a, mux, f := protectedAPIFixture(t, true, protectedMainA, disk, []*User{{ID: oldUUID, Email: "a"}})
	if err := a.userStore.Load(a.persister.checkEmptyStore); err != nil {
		t.Fatal(err)
	}
	if _, err := a.persister.Flush(); err != nil {
		t.Fatal(err)
	}
	w := protectedAPIRequest(mux, "POST", "/sync", disk)
	if w.Code != 200 || w.Body.String() != "{\"added\":1,\"errors\":0,\"removed\":1,\"total\":1}\n" || f.live["managed"].GetByEmail("a") != nil || f.live["managed"].GetByEmail("late") == nil {
		t.Fatalf("/sync treated staged users.json as live roster: %d %s RPC=%v", w.Code, w.Body, f.calls)
	}
	before := mustMain(t, a.persister.path)
	w = protectedAPIRequest(mux, "POST", "/sync", disk)
	if w.Code != 200 || w.Body.String() != "{\"added\":0,\"errors\":0,\"removed\":0,\"total\":1}\n" {
		t.Fatalf("repeated /sync: %d %s", w.Code, w.Body)
	}
	if _, err := a.persister.Flush(); err != nil || !bytes.Equal(before, mustMain(t, a.persister.path)) {
		t.Fatal("repeated /sync disturbed MAIN", err)
	}
}

func TestStep2a8HealthySyncKeepsOrdinaryIdentityContract(t *testing.T) {
	// The protected delta sync should not acquire the recovery path's extra
	// UUID rules or start replacing identities that have the same spelling.
	const sameKeyID = "11111111-1111-4333-8111-111111111111"
	disk := `{"users":[{"id":"` + oldUUID + `","email":"a"},{"id":"` + sameKeyID + `","email":"b"}]}`
	live := []*User{{ID: oldUUID, Email: "a"}, {ID: sameKeyID, Email: "b"}}
	a, mux, f := protectedAPIFixture(t, true, protectedMainA, disk, live)
	if err := a.userStore.Load(a.persister.checkEmptyStore); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{disk, strings.Replace(disk, oldUUID, newUUID, 1)} {
		w := protectedAPIRequest(mux, "POST", "/sync", body)
		if w.Code != 200 || w.Body.String() != "{\"added\":0,\"errors\":0,\"removed\":0,\"total\":2}\n" {
			t.Fatalf("ordinary protected /sync rejected unchanged names: %d %s", w.Code, w.Body)
		}
	}
	for _, call := range f.calls {
		if !strings.HasPrefix(call, "read:") {
			t.Fatalf("sync rewrote same-name identities: %v", f.calls)
		}
	}
}
