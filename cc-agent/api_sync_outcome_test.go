package main

import (
	"bytes"
	"errors"
	"net/http"
	"reflect"
	"testing"

	command "github.com/xtls/xray-core/app/proxyman/command"
)

func TestProtectedSyncReadRefusedBeforeMutation(t *testing.T) {
	a, mux, f := protectedAPIFixture(t, true, protectedMainA, step2a9Roster("a", oldUUID), []*User{{Email: "a", ID: oldUUID}}, InboundEntry{Tag: "second"})
	f.seed(t, "second", "a", oldUUID)
	step2a9Load(t, a)
	before := mustMain(t, a.userStore.filePath)
	lastSync := a.userStore.GetLastSync()
	f.readFault = func(req *command.GetInboundUserRequest) (*command.GetInboundUserResponse, error) {
		if req.Tag == "second" {
			return nil, errors.New("second census unavailable")
		}
		return nil, nil
	}

	w := protectedAPIRequest(mux, http.MethodPost, "/sync", step2a9Roster("b", newUUID))
	if w.Code != http.StatusOK || w.Body.String() != "{\"added\":0,\"errors\":1,\"outcome\":\"read_refused\",\"removed\":0,\"total\":1}\n" {
		t.Errorf("pre-mutation census refusal: %d %s", w.Code, w.Body)
	}
	if want := []string{"read:managed:", "read:second:"}; !reflect.DeepEqual(f.calls, want) {
		t.Errorf("Xray RPCs = %v, want %v", f.calls, want)
	}
	step2a9CheckLive(t, f, "managed", map[string]string{"a": oldUUID})
	step2a9CheckLive(t, f, "second", map[string]string{"a": oldUUID})
	checkProtectedAPIStore(t, a, map[string]string{"a": oldUUID})
	if !a.userStore.GetLastSync().Equal(lastSync) || !bytes.Equal(mustMain(t, a.userStore.filePath), before) {
		t.Error("refused census published a snapshot")
	}
}

func TestProtectedSyncMutationFailureOmitsReadRefusedWithZeroCounts(t *testing.T) {
	a, mux, f := protectedAPIFixture(t, true, protectedMainA, step2a9Roster("a", oldUUID), []*User{{Email: "a", ID: oldUUID}})
	step2a9Load(t, a)
	f.removeFault = func(_, _ string) error { return errors.New("remove acknowledgement unavailable") }

	w := protectedAPIRequest(mux, http.MethodPost, "/sync", step2a9Roster("b", newUUID))
	if w.Code != http.StatusOK || w.Body.String() != "{\"added\":0,\"errors\":1,\"removed\":0,\"total\":1}\n" {
		t.Errorf("mutation attempt must not be classified as read_refused: %d %s", w.Code, w.Body)
	}
	if want := []string{"read:managed:", "remove:managed:a"}; !reflect.DeepEqual(f.calls, want) {
		t.Errorf("Xray RPCs = %v, want %v", f.calls, want)
	}
	checkProtectedAPIStore(t, a, map[string]string{"a": oldUUID})
}
