package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	command "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vless"
	"google.golang.org/protobuf/proto"
)

// API holds dependencies for the HTTP handler layer
type API struct {
	cfg           *Config
	userStore     *UserStore
	xrayClient    *XrayClient
	persister     *ConfigPersister
	onlineTracker *OnlineTracker
	// shipper is nil when access-log collection is disabled.
	shipper *Shipper
	// Bound observations independently of the existing HTTP endpoints.
	reverseObservations chan struct{}
	// Hold until the recovery census, mutations, and gate publication settle.
	recoverySync sync.Mutex
	// Protected user mutations share one critical section from name checks
	// and live RPCs through UserStore commit. Stock requests don't use it.
	protectedUsers sync.Mutex
}

func (a *API) RegisterRoutes(mux *http.ServeMux) {
	a.reverseObservations = make(chan struct{}, 6)
	mux.HandleFunc("GET /health", a.auth(a.handleHealth))
	mux.HandleFunc("GET /xray-health", a.auth(xrayHealthHandler(a.probeXray)))
	mux.HandleFunc("GET /info", a.auth(a.handleInfo))
	mux.HandleFunc("POST /connect", a.auth(a.handleConnect))
	mux.HandleFunc("POST /sync", a.auth(a.denyHTTPMutation(a.handleSync)))
	mux.HandleFunc("POST /users", a.auth(a.denyHTTPMutation(a.handleAddUser)))
	mux.HandleFunc("DELETE /users/{email}", a.auth(a.denyHTTPMutation(a.handleRemoveUser)))
	if a.userStore != nil && a.userStore.protectedMain {
		// A distinct route makes agents without guard support reject the request
		// rather than interpreting it as an unconditional DELETE.
		mux.HandleFunc("DELETE /users/{email}/uuid/{uuid}", a.auth(a.denyHTTPMutation(a.handleRemoveUserByUUID)))
	}
	mux.HandleFunc("GET /stats", a.auth(a.handleStats))
	mux.HandleFunc("GET /online", a.auth(a.handleOnline))
	mux.HandleFunc("GET /online-ips", a.auth(a.handleOnlineIPs))
	mux.HandleFunc("GET /rebuild/reverse-observation/{id}", a.auth(a.handleReverseObservation))
	mux.HandleFunc("POST /restart", a.auth(a.denyHTTPMutation(a.handleRestart)))
}

// denyHTTPMutation runs after authentication and before any handler reads a
// body or touches Xray, the user store, or the persister.
func (a *API) denyHTTPMutation(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.cfg.HTTPMutationPolicy == "deny" {
			jsonErr(w, http.StatusForbidden, "HTTP mutation denied by policy")
			return
		}
		next(w, r)
	}
}

// auth middleware validates the Bearer token
func (a *API) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		token := strings.TrimPrefix(auth, "Bearer ")
		if token == "" || token == auth || token != a.cfg.Token {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func jsonOK(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// The existing /stats handler clears counters and masks gRPC failures with
// zero traffic. Use the same local StatsService, without resetting counters.
func (a *API) probeXray(ctx context.Context) error {
	if a.xrayClient == nil {
		return fmt.Errorf("Xray API client not configured")
	}
	_, err := a.xrayClient.QueryStats(ctx, "", false)
	return err
}

// GET /health — simple liveness probe
func (a *API) handleHealth(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, map[string]string{"status": "ok"})
}

// GET /info — version, uptime, user count
func (a *API) handleInfo(w http.ResponseWriter, r *http.Request) {
	info := map[string]any{
		"agent_version":  Version,
		"xray_version":   getXrayVersion(),
		"uptime_seconds": int(time.Since(startTime).Seconds()),
		"users_count":    a.userStore.Count(),
		"last_sync":      a.userStore.GetLastSync(),
	}
	if a.shipper != nil {
		info["access_logs"] = a.shipper.Status()
	} else {
		info["access_logs"] = ShipperStatus{Enabled: false}
	}
	jsonOK(w, info)
}

// POST /connect — handshake; panel calls this to verify connectivity
func (a *API) handleConnect(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, map[string]any{
		"status":        "connected",
		"agent_version": Version,
		"xray_version":  getXrayVersion(),
	})
}

// POST /sync — full user sync (replace all users)
func (a *API) handleSync(w http.ResponseWriter, r *http.Request) {
	// A request that starts in recovery must not fall through to the ordinary
	// sync path if another request opens the gate while its body is being read.
	recovering := a.userStore != nil && a.userStore.needsFullSync()
	var req struct {
		Users []*User `json:"users"`
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil || dec.Decode(new(json.RawMessage)) != io.EOF {
		jsonErr(w, http.StatusBadRequest, "One full users snapshot required")
		return
	}
	protected := a.userStore.protectedMain
	newMap, err := indexSnapshot(req.Users, protected)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if protected {
		if recovering {
			if !a.protectedUsers.TryLock() {
				jsonErr(w, http.StatusServiceUnavailable, "Recovery sync already in progress")
				return
			}
		} else {
			a.protectedUsers.Lock()
		}
		defer a.protectedUsers.Unlock()
	}
	lease := a.userStore.admitMutation()
	if lease == nil {
		jsonErr(w, http.StatusServiceUnavailable, "user store stopped")
		return
	}
	defer lease.Done()

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	if recovering || a.userStore.needsFullSync() {
		a.handleRecoverySync(ctx, w, lease, req.Users, newMap)
		return
	}
	if protected {
		live, err := a.xrayClient.readProtectedNames(ctx)
		if err != nil {
			log.Printf("[sync] %v", err)
			// Only this read-only phase can certify no mutation was attempted.
			jsonOK(w, map[string]any{
				"added":   0,
				"removed": 0,
				"errors":  1,
				"total":   len(req.Users),
				"outcome": "read_refused",
			})
			return
		}
		added, removed, errors := a.xrayClient.syncProtectedNames(ctx, newMap, live)
		if errors != 0 {
			writeSyncResult(w, added, removed, errors, len(req.Users))
			return
		}
		a.finishSync(w, lease, req.Users, added, removed, 0)
		return
	}

	current := a.userStore.List()
	currentMap := make(map[string]*User, len(current))
	for _, u := range current {
		currentMap[u.Email] = u
	}

	added, removed, errors := 0, 0, 0

	for email := range currentMap {
		if _, exists := newMap[email]; !exists {
			if err := a.xrayClient.RemoveUser(ctx, email); err != nil {
				log.Printf("[sync] Remove %s: %v", email, err)
				errors++
			} else {
				removed++
			}
		}
	}

	for email, u := range newMap {
		if _, exists := currentMap[email]; !exists {
			if err := a.xrayClient.AddUser(ctx, u); err != nil {
				log.Printf("[sync] Add %s: %v", email, err)
				errors++
			} else {
				added++
			}
		}
	}

	a.finishSync(w, lease, req.Users, added, removed, errors)
}

func (a *API) finishSync(w http.ResponseWriter, lease *mutationLease, users []*User, added, removed, errors int) {
	lease.Sync(users)
	a.persister.MarkDirty()
	a.userStore.SaveAsync() // Stop's final snapshot covers closed write admission.

	log.Printf("[sync] Done: +%d -%d errors=%d total=%d", added, removed, errors, len(users))
	writeSyncResult(w, added, removed, errors, len(users))
}

func writeSyncResult(w http.ResponseWriter, added, removed, errors, total int) {
	jsonOK(w, map[string]any{
		"added":   added,
		"removed": removed,
		"errors":  errors,
		"total":   total,
	})
}

// The publisher can stage users.json before updating or restarting Xray.
// Read the live roster on each inbound, not that staged store.
func (c *XrayClient) readProtectedNames(ctx context.Context) ([]map[string]bool, error) {
	if c == nil || c.proxyman == nil || len(c.inbounds) == 0 {
		return nil, fmt.Errorf("HandlerService or managed inbounds unavailable")
	}
	live := make([]map[string]bool, len(c.inbounds))
	for i, ib := range c.inbounds {
		resp, err := c.proxyman.GetInboundUsers(ctx, &command.GetInboundUserRequest{Tag: ib.Tag})
		if err != nil {
			return nil, fmt.Errorf("read protected users on %s: %w", ib.Tag, err)
		}
		if resp == nil {
			return nil, fmt.Errorf("missing protected users response on %s", ib.Tag)
		}
		live[i] = make(map[string]bool, len(resp.Users))
		for _, u := range resp.Users {
			if email := u.GetEmail(); email != "" {
				live[i][email] = true
			}
		}
	}
	return live, nil
}

// Like the ordinary sync, healthy protected sync does not replace same-name identities.
func (c *XrayClient) syncProtectedNames(ctx context.Context, desired map[string]*User, live []map[string]bool) (int, int, int) {
	added, removed := map[string]bool{}, map[string]bool{}
	errors := 0
	// Delete old spellings on every inbound before adding the replacements.
	for i, ib := range c.inbounds {
		client := XrayClient{proxyman: c.proxyman, inbounds: c.inbounds[i : i+1]}
		for email := range live[i] {
			if desired[email] != nil {
				continue
			}
			if err := client.RemoveUser(ctx, email); err != nil {
				log.Printf("[sync] Remove %s on %s: %v", email, ib.Tag, err)
				errors++
			} else {
				removed[email] = true
			}
		}
	}
	if errors != 0 {
		return 0, len(removed), errors
	}
	for i, ib := range c.inbounds {
		client := XrayClient{proxyman: c.proxyman, inbounds: c.inbounds[i : i+1]}
		for email, u := range desired {
			if live[i][email] {
				continue
			}
			if err := client.AddUser(ctx, u); err != nil {
				log.Printf("[sync] Add %s on %s: %v", email, ib.Tag, err)
				errors++
			} else {
				added[email] = true
			}
		}
	}
	return len(added), len(removed), errors
}

// Only a full sync can release a startup conflict.
func (a *API) waitingForSync(w http.ResponseWriter) bool {
	if !a.userStore.needsFullSync() {
		return false
	}
	jsonErr(w, http.StatusServiceUnavailable, "Waiting for full panel /sync")
	return true
}

// POST /users — add a single user
func (a *API) handleAddUser(w http.ResponseWriter, r *http.Request) {
	var u User
	if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
		jsonErr(w, http.StatusBadRequest, "Bad request: "+err.Error())
		return
	}
	if u.ID == "" || u.Email == "" {
		jsonErr(w, http.StatusBadRequest, "id and email are required")
		return
	}
	if a.waitingForSync(w) {
		return
	}
	protected := a.userStore.protectedMain
	if protected {
		a.protectedUsers.Lock()
		defer a.protectedUsers.Unlock()
		if a.waitingForSync(w) {
			return
		}
	}
	lease := a.userStore.admitMutation()
	if lease == nil {
		jsonErr(w, http.StatusServiceUnavailable, "user store stopped")
		return
	}
	defer lease.Done()

	if protected {
		if sibling := a.userStore.foldedSibling(u.Email); sibling != "" {
			jsonErr(w, http.StatusConflict, protectedNameConflict(u.Email, sibling).Error())
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	var err error
	if protected {
		err = a.addProtectedUser(ctx, &u)
	} else {
		err = a.xrayClient.AddUser(ctx, &u)
	}
	if err != nil {
		log.Printf("[api] AddUser %s: %v", u.Email, err)
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	lease.Add(&u)
	a.persister.MarkDirty()
	a.userStore.SaveAsync() // Stop's final snapshot covers closed write admission.

	jsonOK(w, map[string]string{"status": "ok"})
}

// DELETE /users/{email} — remove a single user
func (a *API) handleRemoveUser(w http.ResponseWriter, r *http.Request) {
	if a.waitingForSync(w) {
		return
	}
	protected := a.userStore.protectedMain
	if protected {
		a.protectedUsers.Lock()
		defer a.protectedUsers.Unlock()
		if a.waitingForSync(w) {
			return
		}
	}
	lease := a.userStore.admitMutation()
	if lease == nil {
		jsonErr(w, http.StatusServiceUnavailable, "user store stopped")
		return
	}
	defer lease.Done()
	email := r.PathValue("email")
	if email == "" {
		jsonErr(w, http.StatusBadRequest, "email is required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if protected {
		a.removeExactLiveUser(ctx, email, nil)
	} else if err := a.xrayClient.RemoveUser(ctx, email); err != nil {
		// Log but don't fail — user may not exist in Xray (e.g. after restart)
		log.Printf("[api] RemoveUser %s: %v", email, err)
	}

	lease.Remove(email)
	a.persister.MarkDirty()
	a.userStore.SaveAsync() // Stop's final snapshot covers closed write admission.

	jsonOK(w, map[string]string{"status": "ok"})
}

// DELETE /users/{email}/uuid/{uuid} — revoke only this exact identity.
func (a *API) handleRemoveUserByUUID(w http.ResponseWriter, r *http.Request) {
	email, raw := r.PathValue("email"), r.PathValue("uuid")
	// Xray also accepts custom IDs and noncanonical spellings; only the
	// hyphenated UUID form (with either hex case) is accepted as a guard.
	id, err := uuid.ParseString(raw)
	if email == "" || err != nil || id.String() != strings.ToLower(raw) {
		jsonErr(w, http.StatusBadRequest, "email and a valid UUID are required")
		return
	}
	if a.waitingForSync(w) {
		return
	}
	a.protectedUsers.Lock()
	defer a.protectedUsers.Unlock()
	if a.waitingForSync(w) {
		return
	}
	lease := a.userStore.admitMutation()
	if lease == nil {
		jsonErr(w, http.StatusServiceUnavailable, "user store stopped")
		return
	}
	defer lease.Done()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	status := "ok"
	if !a.removeExactLiveUser(ctx, email, &id) {
		status = "unconfirmed"
	}
	// Remove the old desired identity even if Xray's outcome is unknown,
	// but preserve a successor staged by the publisher.
	if lease.removeIfUUID(email, id) {
		a.persister.MarkDirty()
		a.userStore.SaveAsync()
	}
	jsonOK(w, map[string]string{"status": status})
}

// Xray's lookup and REMOVE both fold names. Check the original spelling on
// each inbound before REMOVE, even if the staged store already has (or lacks)
// this exact name: it can be ahead of the running process. A guarded request
// additionally requires the exact live UUID and reports uncertain RPCs.
func (a *API) removeExactLiveUser(ctx context.Context, email string, expected *uuid.UUID) bool {
	c := a.xrayClient
	if c == nil || c.proxyman == nil || len(c.inbounds) == 0 {
		log.Printf("[api] Read user %s: HandlerService or managed inbounds unavailable", email)
		return false
	}
	confirmed := true
	for _, ib := range c.inbounds {
		live, id, err := c.liveUserIdentity(ctx, ib.Tag, email)
		if err != nil {
			log.Printf("[api] Read user %s on %s: %v", email, ib.Tag, err)
			confirmed = false
			continue
		}
		if live != email || (expected != nil && id != *expected) {
			continue
		}
		resp, err := c.removeProvenLiveUser(ctx, ib.Tag, email)
		if expected != nil && err == nil && resp == nil {
			err = fmt.Errorf("missing remove response")
		}
		if err != nil && (expected != nil || !isUserNotFoundErr(err)) {
			log.Printf("[api] RemoveUser %s on %s: %v", email, ib.Tag, err)
			confirmed = false
		}
	}
	return confirmed
}

func (c *XrayClient) liveUserIdentity(ctx context.Context, tag, email string) (string, uuid.UUID, error) {
	var none uuid.UUID
	resp, err := c.proxyman.GetInboundUsers(ctx, &command.GetInboundUserRequest{Tag: tag, Email: email})
	if err != nil {
		return "", none, err
	}
	if resp == nil || len(resp.Users) > 1 {
		return "", none, fmt.Errorf("malformed filtered user response")
	}
	if len(resp.Users) == 0 {
		return "", none, nil
	}
	u := resp.Users[0]
	// HandlerService wraps a missing user in a repeated field. On the
	// protobuf wire, that nil entry becomes one empty User, not an error.
	if u != nil && proto.Equal(u, &protocol.User{}) {
		return "", none, nil
	}
	if u == nil || u.Email == "" || strings.ToLower(u.Email) != strings.ToLower(email) {
		return "", none, fmt.Errorf("unexpected name in filtered user response")
	}
	account, err := u.GetTypedAccount()
	vlessAccount, ok := account.(*vless.MemoryAccount)
	if err != nil || !ok || vlessAccount == nil || vlessAccount.ID == nil {
		return "", none, fmt.Errorf("invalid VLESS account in filtered user response")
	}
	return u.Email, vlessAccount.ID.UUID(), nil
}

func (c *XrayClient) removeProvenLiveUser(ctx context.Context, tag, email string) (*command.AlterInboundResponse, error) {
	return c.proxyman.AlterInbound(ctx, &command.AlterInboundRequest{
		Tag: tag, Operation: serial.ToTypedMessage(&command.RemoveUserOperation{Email: email}),
	})
}

func (a *API) addProtectedUser(ctx context.Context, u *User) error {
	c := a.xrayClient
	if c == nil || c.proxyman == nil || len(c.inbounds) == 0 {
		return fmt.Errorf("HandlerService or managed inbounds unavailable")
	}
	// A publisher refusal can leave different spellings on different
	// inbounds. Finish all reads before mutating any of them.
	live := make([]string, len(c.inbounds))
	for i, ib := range c.inbounds {
		name, _, err := c.liveUserIdentity(ctx, ib.Tag, u.Email)
		if err != nil {
			return fmt.Errorf("read user %s on %s: %w", u.Email, ib.Tag, err)
		}
		live[i] = name
	}
	// Use the same parser as Xray's AddUser before a replacement can
	// remove a live user. This still accepts Xray's custom IDs.
	if _, err := uuid.ParseString(u.ID); err != nil {
		return fmt.Errorf("invalid VLESS user ID: %w", err)
	}
	for i, ib := range c.inbounds {
		if name := live[i]; name != "" && name != u.Email {
			if _, err := c.removeProvenLiveUser(ctx, ib.Tag, name); err != nil {
				return fmt.Errorf("remove user %s on %s: %w", name, ib.Tag, err)
			}
		}
	}
	var firstErr error
	for i, ib := range c.inbounds {
		_, err := c.proxyman.AlterInbound(ctx, &command.AlterInboundRequest{
			Tag: ib.Tag,
			Operation: serial.ToTypedMessage(&command.AddUserOperation{User: &protocol.User{
				Email: u.Email, Account: serial.ToTypedMessage(&vless.Account{Id: u.ID, Flow: ib.Flow}),
			}}),
		})
		// Preserve the stock exact-name behavior (including a different
		// UUID). A collision where we did not see that exact name is not
		// evidence of a successful add.
		if err != nil && !(live[i] == u.Email && isUserExistsErr(err)) && firstErr == nil {
			firstErr = fmt.Errorf("add user %s on %s: %w", u.Email, ib.Tag, err)
		}
	}
	return firstErr
}

// GET /stats — take one atomic snapshot from Xray (reset=true) and return
// { users: { <userId>: {tx, rx} }, node: {tx, rx} }.
// Users carry per-user uplink/downlink; node is the sum of outbound uplink/downlink
// across all non-API outbounds (i.e. real traffic that traversed Xray).
func (a *API) handleStats(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	rawStats, err := a.xrayClient.QueryStats(ctx, "", true)
	if err != nil {
		log.Printf("[stats] QueryStats: %v", err)
		jsonOK(w, map[string]any{
			"users": map[string]any{},
			"node":  map[string]int64{"tx": 0, "rx": 0},
		})
		return
	}

	snap := ParseSnapshot(rawStats)

	users := make(map[string]map[string]int64, len(snap.Users))
	for email, t := range snap.Users {
		if t.Tx == 0 && t.Rx == 0 {
			continue
		}
		users[email] = map[string]int64{"tx": t.Tx, "rx": t.Rx}
	}

	jsonOK(w, map[string]any{
		"users": users,
		"node":  map[string]int64{"tx": snap.Node.Tx, "rx": snap.Node.Rx},
	})
}

// GET /online — returns log-derived per-user online state.
func (a *API) handleOnline(w http.ResponseWriter, r *http.Request) {
	users := map[string]OnlineUserState{}
	if a.onlineTracker != nil {
		users = a.onlineTracker.Snapshot(time.Now())
	}
	jsonOK(w, map[string]any{
		"users":     users,
		"updatedAt": time.Now().UTC(),
		"timeoutMs": int(defaultOnlineTimeout / time.Millisecond),
	})
}

// POST /restart — restart Xray service. The on-disk config.json already carries
// the current user list (kept in sync by ConfigPersister), so Xray comes back up
// with the correct users on its own — no gRPC replay needed.
func (a *API) handleRestart(w http.ResponseWriter, r *http.Request) {
	if a.waitingForSync(w) {
		return
	}
	// Make sure the latest user set is persisted before the restart so the
	// reloaded Xray cannot pick up a stale snapshot.
	if _, err := a.persister.Flush(); err != nil {
		log.Printf("[api] Restart: config flush failed: %v", err)
		if a.persister.mainLockDir != "" {
			jsonErr(w, http.StatusServiceUnavailable, "protected MAIN flush failed; Xray was not restarted")
			return
		}
	}
	// Flush itself can discover clients added since an empty startup load.
	if a.waitingForSync(w) {
		return
	}

	out, err := exec.Command("systemctl", "restart", "xray").CombinedOutput()
	if err != nil {
		log.Printf("[api] Restart xray error: %v, output: %s", err, out)
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Give Xray a moment to come up before returning, so a follow-up /sync from
	// the panel hits a live gRPC API.
	time.Sleep(2 * time.Second)

	log.Printf("[api] Xray restarted (%d users in config)", a.userStore.Count())
	jsonOK(w, map[string]string{"status": "ok", "users": fmt.Sprintf("%d", a.userStore.Count())})
}

// getXrayVersion reads the installed Xray version by running `xray version`
func getXrayVersion() string {
	out, err := exec.Command("xray", "version").Output()
	if err != nil {
		return "unknown"
	}
	lines := strings.SplitN(string(out), "\n", 2)
	if len(lines) == 0 {
		return "unknown"
	}
	// "Xray 1.8.24 (Xray, Penetrates Everything.) ..."
	parts := strings.Fields(lines[0])
	if len(parts) >= 2 {
		return parts[1]
	}
	return strings.TrimSpace(lines[0])
}
