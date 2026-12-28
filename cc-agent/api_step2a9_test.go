package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"reflect"
	"strings"
	"testing"

	command "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vless"
	"google.golang.org/protobuf/proto"
)

func step2a9User(email, id string) string {
	return fmt.Sprintf(`{"email":%q,"id":%q}`, email, id)
}

func step2a9Roster(email, id string) string {
	return `{"users":[` + step2a9User(email, id) + `]}`
}

func step2a9CheckLive(t *testing.T, f *protectedAPIProxyman, tag string, want map[string]string, retired ...string) {
	t.Helper()
	validator := f.live[tag]
	got := make(map[string]string)
	for _, u := range validator.GetAll() {
		id := u.Account.(*vless.MemoryAccount).ID.UUID()
		got[u.Email] = id.String()
		if validator.Get(id) != u {
			t.Fatalf("%s: name %q does not resolve by its live UUID", tag, u.Email)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s live names/UUIDs = %v, want %v; RPC=%v", tag, got, want, f.calls)
	}
	for _, raw := range retired {
		id, err := uuid.ParseString(raw)
		if err != nil || validator.Get(id) != nil {
			t.Fatalf("%s still serves retired UUID %s (parse: %v)", tag, raw, err)
		}
	}
}

func step2a9CheckDisk(t *testing.T, a *API, wantMain string, want map[string]string) {
	t.Helper()
	if _, err := a.persister.Flush(); err != nil {
		t.Fatal(err)
	}
	a.userStore.pending.Wait() // no new HTTP writers; join the actual async save
	var persisted persistedData
	if err := json.Unmarshal(mustMain(t, a.userStore.filePath), &persisted); err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string)
	for _, u := range persisted.Users {
		got[u.Email] = u.ID
	}
	if len(got) != len(persisted.Users) || !reflect.DeepEqual(got, want) {
		t.Fatalf("users.json names/UUIDs = %v, want %v", persisted.Users, want)
	}
	assertProtectedAPIJSON(t, a.persister.path, wantMain)
}

func step2a9Load(t *testing.T, a *API) {
	t.Helper()
	if err := a.userStore.Load(a.persister.checkEmptyStore); err != nil || a.userStore.needsFullSync() {
		t.Fatalf("staged store not authoritative: %v", err)
	}
}

func TestStep2a9MissingVLESSUserWireShape(t *testing.T) {
	_, _, f := protectedAPIFixture(t, true, protectedMainA, protectedEmptyMarker, []*User{{Email: "Ivan", ID: oldUUID}})
	if u := protocol.ToProtoUser(f.live["managed"].GetByEmail("missing")); u != nil {
		t.Fatal("missing name did not produce nil server-side User")
	}
	resp, err := f.GetInboundUsers(context.Background(), &command.GetInboundUserRequest{Tag: "managed", Email: "missing"})
	if err != nil || len(resp.GetUsers()) != 1 || resp.Users[0] == nil || !proto.Equal(resp.Users[0], &protocol.User{}) {
		t.Fatalf("client missing-name response = %v, err=%v; want one non-nil empty User", resp, err)
	}
	resp, err = f.GetInboundUsers(context.Background(), &command.GetInboundUserRequest{Tag: "managed", Email: "ivan"})
	if err != nil || len(resp.GetUsers()) != 1 || resp.Users[0].GetEmail() != "Ivan" || resp.Users[0].GetAccount() == nil {
		t.Fatalf("wire discarded matched user spelling/account: %v, %v", resp, err)
	}
}

func TestStep2a9FoldedRefusedOrderedDeltas(t *testing.T) {
	for _, first := range []string{http.MethodDelete, http.MethodPost} {
		t.Run(first+"-first", func(t *testing.T) {
			main := strings.Replace(protectedMainA, `"email":"a"`, `"email":"Ivan"`, 1)
			a, mux, f := protectedAPIFixture(t, true, main, step2a9Roster("ivan", newUUID), []*User{{Email: "Ivan", ID: oldUUID}})
			step2a9Load(t, a)
			// Publisher stopped after staging users.json; the agent flushes the
			// new roster onto old routes, but Xray still serves the old identity.
			want := map[string]string{"ivan": newUUID}
			wantMain := strings.Replace(protectedMainA, `{"id":"`+oldUUID+`","email":"a"},`, "", 1)
			wantMain = strings.Replace(wantMain, `"extra":17}]`, `"extra":17},{"email":"ivan","id":"`+newUUID+`","level":0}]`, 1)
			step2a9CheckDisk(t, a, wantMain, want)
			step2a9CheckLive(t, f, "managed", map[string]string{"Ivan": oldUUID})

			del := func() {
				if w := protectedAPIRequest(mux, http.MethodDelete, "/users/Ivan", ""); w.Code != 200 {
					t.Fatalf("queued DELETE: %d %s", w.Code, w.Body)
				}
			}
			add := func() {
				if w := protectedAPIRequest(mux, http.MethodPost, "/users", step2a9User("ivan", newUUID)); w.Code != 200 {
					t.Fatalf("queued POST: %d %s", w.Code, w.Body)
				}
			}
			var calls []string
			if first == http.MethodDelete {
				del()
				step2a9CheckLive(t, f, "managed", map[string]string{}, oldUUID)
				add()
				calls = []string{"read:managed:Ivan", "remove:managed:Ivan", "read:managed:ivan", "add:managed:ivan"}
			} else {
				add()
				step2a9CheckLive(t, f, "managed", want, oldUUID)
				del() // late wrong-case deletion must not remove the new user
				calls = []string{"read:managed:ivan", "remove:managed:Ivan", "add:managed:ivan", "read:managed:Ivan"}
			}
			step2a9CheckLive(t, f, "managed", want, oldUUID)
			step2a9CheckDisk(t, a, wantMain, want)
			if !reflect.DeepEqual(f.calls, calls) {
				t.Fatalf("calls %v, want %v", f.calls, calls)
			}
		})
	}
}

func TestStep2a9PostPlansEachInboundBeforeWrites(t *testing.T) {
	main := strings.Replace(protectedMainA, `{"tag":"peer"`, `{"tag":"second","protocol":"vless","settings":{"clients":[]}},{"tag":"absent","protocol":"vless","settings":{"clients":[]}},{"tag":"peer"`, 1)
	a, mux, f := protectedAPIFixture(t, true, main, step2a9Roster("ivan", newUUID), []*User{{Email: "Ivan", ID: oldUUID}}, InboundEntry{Tag: "second"}, InboundEntry{Tag: "absent"})
	f.seed(t, "second", "ivan", newUUID)
	step2a9Load(t, a)
	if w := protectedAPIRequest(mux, http.MethodPost, "/users", step2a9User("ivan", newUUID)); w.Code != 200 {
		t.Fatalf("POST mixed inbound state: %d %s", w.Code, w.Body)
	}
	want := map[string]string{"ivan": newUUID}
	for _, tag := range []string{"managed", "second", "absent"} {
		step2a9CheckLive(t, f, tag, want, oldUUID)
	}
	wantMain := strings.Replace(main, `{"id":"`+oldUUID+`","email":"a"},`, "", 1)
	wantMain = strings.Replace(wantMain, `"extra":17}]`, `"extra":17},{"email":"ivan","id":"`+newUUID+`","level":0}]`, 1)
	wantMain = strings.ReplaceAll(wantMain, `"clients":[]`, `"clients":[{"email":"ivan","id":"`+newUUID+`","level":0}]`)
	step2a9CheckDisk(t, a, wantMain, want)
	calls := []string{"read:managed:ivan", "read:second:ivan", "read:absent:ivan", "remove:managed:Ivan", "add:managed:ivan", "add:second:ivan", "add:absent:ivan"}
	if !reflect.DeepEqual(f.calls, calls) {
		t.Fatalf("calls %v, want %v", f.calls, calls)
	}
}

func TestStep2a9SameNameUUIDRecreatedOnlyWithDelete(t *testing.T) {
	a, mux, f := protectedAPIFixture(t, true, protectedMainA, step2a9Roster("a", newUUID), []*User{{Email: "a", ID: oldUUID}})
	step2a9Load(t, a)
	post := func() {
		if w := protectedAPIRequest(mux, http.MethodPost, "/users", step2a9User("a", newUUID)); w.Code != 200 {
			t.Fatalf("POST a: %d %s", w.Code, w.Body)
		}
	}
	// Stock POST doesn't replace a live exact-name UUID; only the ordered
	// DELETE + POST deltas against that live identity should recreate it.
	post()
	step2a9CheckLive(t, f, "managed", map[string]string{"a": oldUUID}, newUUID)
	if !reflect.DeepEqual(f.calls, []string{"read:managed:a", "add:managed:a"}) {
		t.Fatalf("exact-name POST changed the stock add operation: %v", f.calls)
	}
	if w := protectedAPIRequest(mux, http.MethodDelete, "/users/a", ""); w.Code != 200 {
		t.Fatalf("DELETE a: %d %s", w.Code, w.Body)
	}
	step2a9CheckLive(t, f, "managed", map[string]string{}, oldUUID)
	post()
	want := map[string]string{"a": newUUID}
	step2a9CheckLive(t, f, "managed", want, oldUUID)
	step2a9CheckDisk(t, a, strings.Replace(protectedMainA, oldUUID, newUUID, 1), want)
}

func TestStep2a9InvalidReplacementDoesNotRemoveLiveUser(t *testing.T) {
	a, mux, f := protectedAPIFixture(t, true, protectedMainA, step2a9Roster("ivan", newUUID), []*User{{Email: "Ivan", ID: oldUUID}})
	step2a9Load(t, a)
	if w := protectedAPIRequest(mux, http.MethodPost, "/users", step2a9User("ivan", strings.Repeat("x", 31))); w.Code != 500 {
		t.Fatalf("POST invalid replacement: %d %s", w.Code, w.Body)
	}
	step2a9CheckLive(t, f, "managed", map[string]string{"Ivan": oldUUID})
}

func TestStep2a9PostReadOrRemoveFailure(t *testing.T) {
	for _, scenario := range []string{"rpc-read", "ambiguous", "foreign-name", "nameless-nonempty", "no-account", "remove-not-found"} {
		t.Run(scenario, func(t *testing.T) {
			disk := step2a9Roster("ivan", newUUID)
			a, mux, f := protectedAPIFixture(t, true, protectedMainA, disk, []*User{{Email: "Ivan", ID: oldUUID}}, InboundEntry{Tag: "later"})
			f.seed(t, "later", "Ivan", oldUUID)
			step2a9Load(t, a)
			f.readFault = func(req *command.GetInboundUserRequest) (*command.GetInboundUserResponse, error) {
				if req.Tag != "later" {
					return nil, nil
				}
				var users []*protocol.User
				switch scenario {
				case "rpc-read":
					return nil, errors.New("read unavailable")
				case "ambiguous":
					users = []*protocol.User{recoveryTestUser("Ivan", oldUUID, ""), recoveryTestUser("ivan", newUUID, "")}
				case "foreign-name":
					users = []*protocol.User{recoveryTestUser("other", oldUUID, "")}
				case "nameless-nonempty":
					users = []*protocol.User{{Level: 1}}
				case "no-account":
					users = []*protocol.User{{Email: "Ivan"}}
				default:
					return nil, nil
				}
				return &command.GetInboundUserResponse{Users: users}, nil
			}
			calls := []string{"read:managed:ivan", "read:later:ivan"}
			if scenario == "remove-not-found" {
				f.removeFault = func(_, _ string) error { return errors.New("inbound handler not found") }
				calls = append(calls, "remove:managed:Ivan")
			}
			// A different UUID for the requested exact store spelling exposes
			// an accidental commit even when live and staged spellings differ.
			w := protectedAPIRequest(mux, http.MethodPost, "/users", step2a9User("ivan", oldUUID))
			if w.Code != 500 || !reflect.DeepEqual(f.calls, calls) {
				t.Errorf("POST %s: %d %s RPC=%v want %v", scenario, w.Code, w.Body, f.calls, calls)
			}
			for _, tag := range []string{"managed", "later"} {
				step2a9CheckLive(t, f, tag, map[string]string{"Ivan": oldUUID}, newUUID)
			}
			a.userStore.pending.Wait()
			if got := a.userStore.List(); len(got) != 1 || got[0].Email != "ivan" || got[0].ID != newUUID || string(mustMain(t, a.userStore.filePath)) != disk || string(mustMain(t, a.persister.path)) != protectedMainA {
				t.Fatal("failed POST changed the staged store or disk")
			}
		})
	}
}

func TestStep2a9DeleteLookupOrRemoveFailureContinues(t *testing.T) {
	for _, scenario := range []string{"read", "malformed", "remove"} {
		t.Run(scenario, func(t *testing.T) {
			main := strings.Replace(protectedMainA, `{"tag":"peer"`, `{"tag":"second","protocol":"vless","settings":{"clients":[`+step2a9User("a", oldUUID)+`]}},{"tag":"peer"`, 1)
			a, mux, f := protectedAPIFixture(t, true, main, step2a9Roster("a", oldUUID), []*User{{Email: "a", ID: oldUUID}}, InboundEntry{Tag: "second"})
			f.seed(t, "second", "a", oldUUID)
			step2a9Load(t, a)
			var logs bytes.Buffer
			previous := log.Writer()
			log.SetOutput(&logs)
			defer log.SetOutput(previous)
			calls := []string{"read:managed:a"}
			op := "Read"
			if scenario == "remove" {
				calls = append(calls, "remove:managed:a")
				op = "RemoveUser"
				f.removeFault = func(tag, _ string) error {
					if tag == "managed" {
						return errors.New("denied remove")
					}
					return nil
				}
			} else {
				f.readFault = func(req *command.GetInboundUserRequest) (*command.GetInboundUserResponse, error) {
					if req.Tag != "managed" {
						return nil, nil
					}
					if scenario == "malformed" {
						return &command.GetInboundUserResponse{Users: []*protocol.User{{Email: "a"}}}, nil
					}
					return nil, errors.New("read unavailable")
				}
			}
			calls = append(calls, "read:second:a", "remove:second:a")
			if w := protectedAPIRequest(mux, http.MethodDelete, "/users/a", ""); w.Code != 200 || !reflect.DeepEqual(f.calls, calls) {
				t.Errorf("DELETE %s: %d %s RPC=%v want %v", scenario, w.Code, w.Body, f.calls, calls)
			}
			step2a9CheckLive(t, f, "managed", map[string]string{"a": oldUUID})
			step2a9CheckLive(t, f, "second", map[string]string{}, oldUUID)
			wantMain := strings.Replace(main, `{"id":"`+oldUUID+`","email":"a"},`, "", 1)
			wantMain = strings.Replace(wantMain, `"clients":[`+step2a9User("a", oldUUID)+`]`, `"clients":[]`, 1)
			step2a9CheckDisk(t, a, wantMain, map[string]string{})
			if !strings.Contains(logs.String(), "[api] "+op) || !strings.Contains(logs.String(), "managed") {
				t.Fatalf("failure not logged: %s", logs.String())
			}
		})
	}
}

func TestStep2a9OffKeepsDeltaAndSyncCallTrace(t *testing.T) {
	a, mux, f := protectedAPIFixture(t, false, protectedMainA, step2a9Roster("ivan", newUUID), []*User{{Email: "Ivan", ID: oldUUID}})
	step2a9Load(t, a)
	for _, r := range []struct{ method, path, body string }{
		{http.MethodPost, "/users", step2a9User("ivan", newUUID)},
		{http.MethodDelete, "/users/Ivan", ""},
		{http.MethodPost, "/sync", step2a9Roster("next", oldUUID)},
	} {
		if w := protectedAPIRequest(mux, r.method, r.path, r.body); w.Code != 200 {
			t.Fatalf("OFF %s %s: %d %s", r.method, r.path, w.Code, w.Body)
		}
	}
	calls := []string{"add:managed:ivan", "remove:managed:Ivan", "remove:managed:ivan", "add:managed:next"}
	if !reflect.DeepEqual(f.calls, calls) {
		t.Fatalf("OFF calls %v, want %v", f.calls, calls)
	}
	step2a9CheckLive(t, f, "managed", map[string]string{"next": oldUUID}, newUUID)
}

func TestStep2a9HealthySyncKeepsPerInboundCensus(t *testing.T) {
	disk := step2a9Roster("ivan", newUUID)
	main := strings.Replace(protectedMainA, `{"tag":"peer"`, `{"tag":"second","protocol":"vless","settings":{"clients":[]}},{"tag":"peer"`, 1)
	a, mux, f := protectedAPIFixture(t, true, main, disk, []*User{{Email: "Ivan", ID: oldUUID}}, InboundEntry{Tag: "second"})
	// The other inbound already has the exact desired name with a different
	// UUID. Healthy sync continues to reconcile names, not existing UUIDs.
	f.seed(t, "second", "ivan", oldUUID)
	step2a9Load(t, a)
	w := protectedAPIRequest(mux, http.MethodPost, "/sync", disk)
	if w.Code != 200 || w.Body.String() != "{\"added\":1,\"errors\":0,\"removed\":1,\"total\":1}\n" {
		t.Fatalf("/sync mixed live spellings: %d %s", w.Code, w.Body)
	}
	calls := []string{"read:managed:", "read:second:", "remove:managed:Ivan", "add:managed:ivan"}
	if !reflect.DeepEqual(f.calls, calls) {
		t.Fatalf("/sync calls %v, want %v", f.calls, calls)
	}
	step2a9CheckLive(t, f, "managed", map[string]string{"ivan": newUUID}, oldUUID)
	step2a9CheckLive(t, f, "second", map[string]string{"ivan": oldUUID}, newUUID)
}
