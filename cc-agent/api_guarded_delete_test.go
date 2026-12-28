package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	command "github.com/xtls/xray-core/app/proxyman/command"
)

func checkProtectedAPIStore(t *testing.T, a *API, want map[string]string) {
	t.Helper()
	a.userStore.pending.Wait()
	var disk persistedData
	if err := json.Unmarshal(mustMain(t, a.userStore.filePath), &disk); err != nil {
		t.Fatal(err)
	}
	for source, roster := range map[string][]*User{"memory": a.userStore.List(), "disk": disk.Users} {
		got := make(map[string]string)
		for _, user := range roster {
			got[user.Email] = user.ID
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s store = %v, want %v", source, got, want)
		}
	}
}

func TestGuardedDeleteMatchesExactLiveEmailAndUUIDOnEachInbound(t *testing.T) {
	const email = "a@example.org"
	const stale = "abcdef01-2345-4678-9abc-def012345678"
	a, mux, f := protectedAPIFixture(t, true, protectedMainA, step2a9Roster(email, newUUID), []*User{{Email: email, ID: stale}},
		InboundEntry{Tag: "current"}, InboundEntry{Tag: "different-case"}, InboundEntry{Tag: "missing"})
	f.seed(t, "current", email, newUUID)
	f.seed(t, "different-case", "A@example.org", stale)
	step2a9Load(t, a)

	path := "/users/a%40example.org/uuid/" + strings.ToUpper(stale)
	if w := protectedAPIRequest(mux, http.MethodDelete, path, ""); w.Code != http.StatusOK || w.Body.String() != "{\"status\":\"ok\"}\n" {
		t.Fatalf("guarded DELETE: %d %s", w.Code, w.Body)
	}
	wantCalls := []string{"read:managed:" + email, "remove:managed:" + email, "read:current:" + email, "read:different-case:" + email, "read:missing:" + email}
	if !reflect.DeepEqual(f.calls, wantCalls) {
		t.Errorf("Xray RPCs = %v, want %v", f.calls, wantCalls)
	}
	step2a9CheckLive(t, f, "managed", map[string]string{}, stale)
	step2a9CheckLive(t, f, "current", map[string]string{email: newUUID}, stale)
	step2a9CheckLive(t, f, "different-case", map[string]string{"A@example.org": stale})
	checkProtectedAPIStore(t, a, map[string]string{email: newUUID})
}

func TestGuardedDeleteUnconfirmedStillRemovesMatchingStoreEntry(t *testing.T) {
	for _, fault := range []string{"read", "remove"} {
		t.Run(fault, func(t *testing.T) {
			a, mux, f := protectedAPIFixture(t, true, protectedMainA, step2a9Roster("a", oldUUID), []*User{{Email: "a", ID: oldUUID}}, InboundEntry{Tag: "second"})
			f.seed(t, "second", "a", oldUUID)
			step2a9Load(t, a)
			wantCalls := []string{"read:managed:a"}
			if fault == "read" {
				f.readFault = func(req *command.GetInboundUserRequest) (*command.GetInboundUserResponse, error) {
					if req.Tag == "managed" {
						return nil, errors.New("read unavailable")
					}
					return nil, nil
				}
			} else {
				wantCalls = append(wantCalls, "remove:managed:a")
				f.removeFault = func(tag, _ string) error {
					if tag == "managed" {
						return errors.New("inbound not found") // Not proof that the exact user was removed.
					}
					return nil
				}
			}
			wantCalls = append(wantCalls, "read:second:a", "remove:second:a")
			path := "/users/a/uuid/" + oldUUID
			if w := protectedAPIRequest(mux, http.MethodDelete, path, ""); w.Code != http.StatusOK || w.Body.String() != "{\"status\":\"unconfirmed\"}\n" {
				t.Fatalf("guarded DELETE on %s fault: %d %s", fault, w.Code, w.Body)
			}
			if !reflect.DeepEqual(f.calls, wantCalls) {
				t.Errorf("Xray RPCs = %v, want %v", f.calls, wantCalls)
			}
			step2a9CheckLive(t, f, "managed", map[string]string{"a": oldUUID})
			step2a9CheckLive(t, f, "second", map[string]string{}, oldUUID)
			checkProtectedAPIStore(t, a, map[string]string{})
		})
	}
}

func TestGuardedDeleteRejectsBeforeXrayOrStore(t *testing.T) {
	for _, tc := range []struct {
		name, token, policy, id string
		protected               bool
		code                    int
	}{
		{"off", "fixture", "", oldUUID, false, http.StatusNotFound},
		{"no-auth", "", "", oldUUID, true, http.StatusUnauthorized},
		{"wrong-auth", "wrong", "", oldUUID, true, http.StatusUnauthorized},
		{"policy-deny", "fixture", "deny", oldUUID, true, http.StatusForbidden},
		{"custom-vless-id", "fixture", "", "custom-id", true, http.StatusBadRequest},
		{"compact-uuid", "fixture", "", strings.ReplaceAll(oldUUID, "-", ""), true, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, mux, f := protectedAPIFixture(t, tc.protected, protectedMainA, step2a9Roster("a", oldUUID), []*User{{Email: "a", ID: oldUUID}})
			step2a9Load(t, a)
			a.cfg.HTTPMutationPolicy = tc.policy
			r := httptest.NewRequest(http.MethodDelete, "/users/a/uuid/"+tc.id, nil)
			if tc.token != "" {
				r.Header.Set("Authorization", "Bearer "+tc.token)
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != tc.code {
				t.Errorf("HTTP status = %d (%s), want %d", w.Code, w.Body, tc.code)
			}
			if len(f.calls) != 0 {
				t.Errorf("rejected guard reached Xray: %v", f.calls)
			}
			checkProtectedAPIStore(t, a, map[string]string{"a": oldUUID})
		})
	}
}
