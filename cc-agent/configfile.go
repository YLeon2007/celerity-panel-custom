package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// ConfigPersister keeps the on-disk Xray config.json in sync with the agent's
// authoritative user list (UserStore). Live user changes are applied to the
// running Xray over gRPC; this persister mirrors them into config.json so that
// any Xray restart (systemd/crash/OOM) reloads the correct user set instead of
// a stale snapshot. It only ever rewrites the settings.clients arrays of the
// inbounds the agent manages (cfg.Inbounds); every other part of the config
// (routing, outbounds, tls, stream, cascade inbounds) is preserved verbatim.
type ConfigPersister struct {
	path     string
	inbounds []InboundEntry
	store    *UserStore

	mu        sync.Mutex
	dirty     chan struct{}
	done      chan struct{}
	loopDone  chan struct{}
	stopOnce  sync.Once
	stopped   bool
	stopErr   error
	debounce  time.Duration
	writeFile func(string, []byte) error // test seam at the real atomic write boundary

	// Managed clients last published by this process before its first /sync.
	// Guarded by store.startupMu, including checks from the user-file save path.
	startupClients map[string]map[configClientKey]struct{}

	mainLockDir     string // immutable after construction; empty is stock 1.6.2
	mainLockWait    time.Duration
	mainUnconfirmed bool // guarded by mu; never retry an ambiguous rename
	syncMain        func(*os.File) error
}

func NewConfigPersister(path string, inbounds []InboundEntry, store *UserStore) *ConfigPersister {
	p := &ConfigPersister{
		path:         path,
		inbounds:     inbounds,
		store:        store,
		dirty:        make(chan struct{}, 1),
		done:         make(chan struct{}),
		loopDone:     make(chan struct{}),
		debounce:     1 * time.Second,
		writeFile:    atomicWriteFile,
		syncMain:     (*os.File).Sync,
		mainLockWait: time.Second,
	}
	// A service must be opted in on the physical node. Do not install this
	// setting until every other writer and the STOP ordering are qualified.
	if store.protectedMain {
		p.mainLockDir = mainWriterDir
	}
	return p
}

// MarkDirty schedules a debounced flush. Non-blocking and safe to call from any
// request handler; bursts coalesce into a single write.
func (p *ConfigPersister) MarkDirty() {
	select {
	case <-p.done:
		return
	default:
	}
	select {
	case p.dirty <- struct{}{}:
	default:
	}
}

// run is the debounce loop: it flushes the config ~debounce after the last
// change, bounding writes to at most one per debounce interval regardless of
// churn. Stop() ends the loop.
func (p *ConfigPersister) run() {
	defer close(p.loopDone)
	var timer *time.Timer
	var timerC <-chan time.Time
	for {
		select {
		case <-p.done:
			if timer != nil {
				timer.Stop()
			}
			return
		case <-p.dirty:
			if timer == nil {
				timer = time.NewTimer(p.debounce)
				timerC = timer.C
			} else {
				timer.Stop()
				timer.Reset(p.debounce)
			}
		case <-timerC:
			timer = nil
			timerC = nil
			if _, err := p.Flush(); err != nil {
				log.Printf("[config] Flush failed: %v", err)
				if errors.Is(err, errMainLockBusy) {
					p.MarkDirty()
				}
			}
		}
	}
}

// Stop closes admission, waits for the debounce loop and any in-flight Flush,
// then flushes the latest user snapshot before acknowledging. It is idempotent.
// All Flush calls after Stop are rejected; callers must not attempt a final Flush.
func (p *ConfigPersister) Stop() error {
	p.stopOnce.Do(func() {
		p.mu.Lock()
		p.stopped = true
		close(p.done)
		p.mu.Unlock()
		<-p.loopDone
		p.mu.Lock()
		_, p.stopErr = p.flushLocked(8 * time.Second)
		p.mu.Unlock()
	})
	return p.stopErr
}

var errPersisterStopped = errors.New("config persister stopped")

// Flush reads the on-disk config, replaces the clients of every managed inbound
// with the current user list, and atomically writes the file back. It returns
// changed=true only for a rewrite eligible for startup heal. Writes in the
// empty-startup window only mirror deltas already applied to Xray; they must
// not arm a heal that could run after a later reflush is blocked. A missing
// config is treated as a no-op.
func (p *ConfigPersister) Flush() (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return false, errPersisterStopped
	}
	return p.flushLocked(p.mainLockWait)
}

var errStartupConfigClients = errors.New("empty startup store conflicts with managed inbound clients")

// Called by Load and by user-file saves with store.startupMu held.
func (p *ConfigPersister) checkEmptyStore() error {
	if p.mainLockDir != "" {
		// The store already holds startupMu. This check is read-only; taking G
		// here would invert the protected flush's G -> startupMu order.
		dir, err := openMainDir(filepath.Dir(p.path))
		if err != nil {
			return err
		}
		defer dir.Close()
		image, err := readMainImage(filepath.Join(mainDirPath(dir), filepath.Base(p.path)))
		if err != nil || !stillNamed(dir) {
			return errForeignMain
		}
		if _, err := decodeMain(image.raw); err != nil {
			return err
		}
		return p.checkStartupClients(image.raw, p.managedFlows())
	}
	data, err := os.ReadFile(p.path)
	if err != nil {
		return err
	}
	return p.checkStartupClients(data, p.managedFlows())
}

func (p *ConfigPersister) managedFlows() map[string]string {
	managed := make(map[string]string, len(p.inbounds))
	for _, ib := range p.inbounds {
		managed[ib.Tag] = ib.Flow
	}
	return managed
}

// Scan all managed inbounds in the snapshot being written. Clients from our
// own earlier delta flushes are not evidence of late external population.
func (p *ConfigPersister) checkStartupClients(data []byte, managed map[string]string) error {
	var cfg struct {
		Inbounds []struct {
			Tag      string
			Settings json.RawMessage
		}
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("parse %s: %w", p.path, err)
	}
	if cfg.Inbounds == nil {
		return errors.New("missing inbounds in Xray config")
	}
	for _, ib := range cfg.Inbounds {
		tag := ib.Tag
		if _, ok := managed[tag]; !ok {
			continue
		}
		var settings struct{ Clients []any }
		if err := json.Unmarshal(ib.Settings, &settings); err != nil {
			return fmt.Errorf("read clients for managed inbound %q: %w", tag, err)
		}
		clients := settings.Clients
		known := p.startupClients[tag]
		if p.mainLockDir == "" && len(clients) > len(known) {
			return errStartupConfigClients
		}
		seen := make(map[configClientKey]struct{}, len(clients))
		for _, client := range clients {
			c, ok := client.(map[string]any)
			key := clientKey(c)
			email, present := c["email"]
			if p.mainLockDir != "" && ok && key.id != "" && (!present || email == "") {
				continue // anonymous clients are never owned by UserStore
			}
			_, owned := known[key]
			_, duplicate := seen[key]
			if !ok || !owned || duplicate {
				return errStartupConfigClients
			}
			seen[key] = struct{}{}
		}
	}
	return nil
}

// flushLocked is also used by Stop for its final write after admission closes.
func (p *ConfigPersister) flushLocked(lockWait time.Duration) (bool, error) {
	var lock *os.File
	if p.mainLockDir != "" {
		if p.mainUnconfirmed {
			return false, errMainOutcome
		}
		var err error
		lock, err = p.lockMain(lockWait)
		if err != nil {
			return false, err
		}
		defer lock.Close()
	}
	snapshot, ok, check, done := p.store.persistenceSnapshot()
	defer done()
	if !ok {
		if lock != nil && p.stopped {
			return false, errors.New("protected MAIN final flush requires an authoritative UserStore")
		}
		return false, nil
	}
	guarded := check != nil
	if lock != nil {
		changed, err := p.flushProtected(lock, snapshot.Users, guarded)
		// A marked empty load never holds the startup-check gate. Consume the
		// marker on a successful flush even when MAIN was already unchanged.
		if err == nil && !guarded {
			if err := p.store.consumePanelConfirmedEmpty(); err != nil {
				log.Printf("[store] Could not remove panelConfirmedEmpty: %v", err)
			}
		}
		return changed, err
	}
	data, err := os.ReadFile(p.path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", p.path, err)
	}
	managed := p.managedFlows()
	if guarded {
		if err := p.checkStartupClients(data, managed); err != nil {
			return false, p.store.checkStartupConflict(err)
		}
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		// A hand-edited config with comments/trailing commas lands here. Keep the
		// existing file untouched; the live gRPC state is unaffected.
		return false, fmt.Errorf("parse %s: %w", p.path, err)
	}
	inbounds, ok := root["inbounds"].([]any)
	if !ok {
		return false, nil
	}
	users := snapshot.Users
	var nextClients map[string]map[configClientKey]struct{}
	if guarded {
		nextClients = make(map[string]map[configClientKey]struct{}, len(managed))
	}
	changed := false
	for _, ibAny := range inbounds {
		ib, ok := ibAny.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := ib["tag"].(string)
		flow, isManaged := managed[tag]
		if !isManaged {
			continue
		}

		desired := buildConfigClients(users, flow)
		if guarded {
			keys := make(map[configClientKey]struct{}, len(users))
			for _, u := range users {
				keys[configClientKey{u.ID, u.Email, flow}] = struct{}{}
			}
			nextClients[tag] = keys
		}

		settings, ok := ib["settings"].(map[string]any)
		if !ok {
			settings = map[string]any{}
			ib["settings"] = settings
		}
		existing, _ := settings["clients"].([]any)
		if clientsEqual(existing, desired) {
			continue
		}
		settings["clients"] = desired
		changed = true
	}

	if !changed {
		return false, nil
	}

	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, fmt.Errorf("marshal %s: %w", p.path, err)
	}

	if err := p.writeFile(p.path, out); err != nil {
		return false, err
	}
	if guarded {
		p.startupClients = nextClients
	}
	log.Printf("[config] Rewrote %s (%d users)", p.path, len(users))
	return !guarded, nil
}

// This is the same directory inode used by HostMainFlock, not a lock file.
const mainWriterDir = "/etc/systemd/system"
const guardedMainLimit = 32 << 20

func protectedMainEnabled() bool { return os.Getenv("C3_MAIN_WRITER_PROTECTED") == "1" }

var (
	errForeignMain  = errors.New("protected MAIN preimage not confirmed")
	errMainLockBusy = errors.New("protected MAIN writer busy before read")
	errMainOutcome  = errors.New("protected MAIN publication outcome unknown")
)

func openMainDir(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, errForeignMain
	}
	return f, nil
}

func stillNamed(f *os.File) bool {
	a, err := f.Stat()
	b, namedErr := os.Lstat(f.Name())
	return err == nil && namedErr == nil && os.SameFile(a, b)
}

func (p *ConfigPersister) lockMain(wait time.Duration) (*os.File, error) {
	lock, err := openMainDir(p.mainLockDir)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			if stillNamed(lock) {
				return lock, nil
			}
			err = errForeignMain
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EINTR {
			lock.Close()
			return nil, fmt.Errorf("lock protected MAIN: %w", err)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			lock.Close()
			return nil, errMainLockBusy
		}
		time.Sleep(min(20*time.Millisecond, remaining))
	}
}

type mainImage struct {
	raw  []byte
	stat syscall.Stat_t
}

func sameMainStat(a, b syscall.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim &&
		a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink
}

// Linux descriptor-relative path. Never put a stage outside the pinned parent.
func mainDirPath(dir *os.File) string { return fmt.Sprintf("/proc/self/fd/%d", dir.Fd()) }

func readMainImage(path string) (mainImage, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return mainImage{}, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var before, after, named syscall.Stat_t
	if syscall.Fstat(fd, &before) != nil || before.Mode&syscall.S_IFMT != syscall.S_IFREG || before.Nlink != 1 ||
		before.Mode&07022 != 0 || before.Size > guardedMainLimit || before.Uid != uint32(os.Geteuid()) {
		return mainImage{}, errForeignMain
	}
	// Do not replace an ACL or a labelled file with an unlabelled inode.
	if size, err := syscall.Listxattr(fmt.Sprintf("/proc/self/fd/%d", fd), nil); err != nil || size != 0 {
		return mainImage{}, errForeignMain
	}
	raw, err := io.ReadAll(io.LimitReader(f, guardedMainLimit+1))
	if err != nil || int64(len(raw)) != before.Size || syscall.Fstat(fd, &after) != nil || syscall.Lstat(path, &named) != nil ||
		!sameMainStat(before, after) || !sameMainStat(before, named) {
		return mainImage{}, errForeignMain
	}
	return mainImage{raw, before}, nil
}

// Xray decodes struct fields case-insensitively. Reject duplicate case-folded
// keys before a re-serialization could change which value wins. UseNumber
// retains the exact number spelling even in unknown fields.
func mainFoldKey(name string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}
			r = next
		}
	}, name)
}

func decodeMain(data []byte) (map[string]any, error) {
	canonical := map[string]string{}
	for _, name := range []string{"inbounds", "tag", "protocol", "settings", "clients", "id", "email", "flow"} {
		canonical[mainFoldKey(name)] = name
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		if depth > 128 {
			return nil, errForeignMain
		}
		token, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch token {
		case json.Delim('{'):
			obj := map[string]any{}
			seen := map[string]bool{}
			for dec.More() {
				key, err := dec.Token()
				name, ok := key.(string)
				folded := mainFoldKey(name)
				if expected := canonical[folded]; err != nil || !ok || seen[folded] ||
					strings.ContainsRune(name, utf8.RuneError) || expected != "" && name != expected {
					return nil, errForeignMain
				}
				seen[folded] = true
				obj[name], err = read(depth + 1)
				if err != nil {
					return nil, err
				}
			}
			_, err = dec.Token()
			return obj, err
		case json.Delim('['):
			items := []any{}
			for dec.More() {
				item, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				items = append(items, item)
			}
			_, err = dec.Token()
			return items, err
		default:
			if s, ok := token.(string); ok && strings.ContainsRune(s, utf8.RuneError) {
				return nil, errForeignMain
			}
			return token, nil
		}
	}
	v, err := read(0)
	root, ok := v.(map[string]any)
	if _, tail := dec.Token(); !utf8.Valid(data) || err != nil || !ok || tail != io.EOF {
		return nil, errForeignMain
	}
	return root, nil
}

func (p *ConfigPersister) flushProtected(lock *os.File, users []*User, guarded bool) (bool, error) {
	dir, err := openMainDir(filepath.Dir(p.path))
	if err != nil {
		return false, err
	}
	defer dir.Close()
	path := filepath.Join(mainDirPath(dir), filepath.Base(p.path))
	image, err := readMainImage(path)
	if err != nil {
		return false, err
	}
	managed := p.managedFlows()
	if len(managed) != len(p.inbounds) || len(managed) == 0 || !stillNamed(dir) {
		return false, errForeignMain
	}
	root, err := decodeMain(image.raw)
	if err != nil {
		return false, err
	}
	inbounds, ok := root["inbounds"].([]any)
	if !ok {
		return false, errForeignMain
	}
	if guarded {
		if err := p.checkStartupClients(image.raw, managed); err != nil {
			conflict := p.store.checkStartupConflict(err)
			if p.stopped {
				return false, err
			}
			return false, conflict
		}
	}
	nextClients := make(map[string]map[configClientKey]struct{}, len(managed))
	seen := make(map[string]bool)
	matched := 0
	changed := false
	for _, item := range inbounds {
		inbound, ok := item.(map[string]any)
		if !ok {
			return false, errForeignMain
		}
		v, hasTag := inbound["tag"]
		tag, ok := v.(string)
		if hasTag && (!ok || tag == "" || seen[tag]) {
			return false, errForeignMain
		}
		if !hasTag {
			continue
		}
		seen[tag] = true
		flow, ours := managed[tag]
		if !ours {
			continue
		}
		matched++
		settings, ok := inbound["settings"].(map[string]any)
		if !ok || inbound["protocol"] != "vless" {
			return false, errForeignMain
		}
		clients, ok := settings["clients"].([]any)
		if !ok {
			return false, errForeignMain
		}
		desired, err := mergeProtectedClients(clients, users, flow)
		if err != nil {
			return false, err
		}
		if guarded {
			keys := make(map[configClientKey]struct{}, len(users))
			for _, u := range users {
				keys[configClientKey{u.ID, u.Email, flow}] = struct{}{}
			}
			nextClients[tag] = keys
		}
		settings["clients"] = desired
		changed = changed || !reflect.DeepEqual(clients, desired)
	}
	if matched != len(managed) {
		return false, errForeignMain
	}
	if !changed {
		return false, nil
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil || len(out) > guardedMainLimit {
		return false, errForeignMain
	}
	if err := p.publishProtected(lock, dir, path, image, out); err != nil {
		return false, err
	}
	if guarded {
		p.startupClients = nextClients
	}
	// Flush's bool arms the legacy startup heal; disk publication alone is not
	// evidence that the live Xray process needs a restart.
	return false, nil
}

func mergeProtectedClients(clients []any, users []*User, flow string) ([]any, error) {
	byEmail := make(map[string]*User, len(users))
	folded := make(map[string]string, len(users))
	for _, u := range users {
		if u == nil || u.ID == "" || u.Email == "" {
			return nil, errForeignMain
		}
		// These are the only named users allowed in the result. Do not apply
		// this check to the preimage: it may be what this flush is repairing.
		if err := indexProtectedName(folded, u.Email); err != nil {
			return nil, err
		}
		byEmail[u.Email] = u
	}
	result := make([]any, 0, len(clients)+len(users))
	existingIDs, nextIDs, names := map[string]bool{}, map[string]bool{}, map[string]bool{}
	appendClient := func(c map[string]any, id string) error {
		key := strings.ToLower(id)
		if nextIDs[key] {
			return errForeignMain
		}
		nextIDs[key] = true
		result = append(result, c)
		return nil
	}
	for _, value := range clients {
		c, ok := value.(map[string]any)
		if !ok {
			return nil, errForeignMain
		}
		id, ok := c["id"].(string)
		key := strings.ToLower(id)
		if !ok || id == "" || existingIDs[key] {
			return nil, errForeignMain
		}
		existingIDs[key] = true
		var email string
		if v, exists := c["email"]; exists {
			email, ok = v.(string)
			if !ok || email != "" && names[email] {
				return nil, errForeignMain
			}
		}
		if email == "" {
			if err := appendClient(c, id); err != nil {
				return nil, err
			}
			continue
		}
		names[email] = true
		u := byEmail[email]
		if u != nil {
			// Keep fields not owned by the agent even when the UUID rotates.
			next := make(map[string]any, len(c)+1)
			for k, v := range c {
				next[k] = v
			}
			next["id"] = u.ID
			if flow != "" {
				next["flow"] = flow
			} else {
				delete(next, "flow")
			}
			if err := appendClient(next, u.ID); err != nil {
				return nil, err
			}
		}
	}
	// Keep the snapshot's established ordering for new clients.
	for _, u := range users {
		if !names[u.Email] {
			client := map[string]any{"id": u.ID, "email": u.Email, "level": json.Number("0")}
			if flow != "" {
				client["flow"] = flow
			}
			if err := appendClient(client, u.ID); err != nil {
				return nil, err
			}
		}
	}
	return result, nil
}

func (p *ConfigPersister) publishProtected(lock, dir *os.File, path string, before mainImage, out []byte) error {
	stage, err := os.CreateTemp(mainDirPath(dir), ".config.agent-*")
	if err != nil {
		return err
	}
	defer stage.Close()
	defer os.Remove(stage.Name())
	if _, err := stage.Write(out); err != nil {
		return err
	}
	if err := stage.Chown(int(before.stat.Uid), int(before.stat.Gid)); err != nil {
		return err
	}
	if err := stage.Chmod(os.FileMode(before.stat.Mode & 0777)); err != nil {
		return err
	}
	if err := p.syncMain(stage); err != nil {
		return err
	}
	var synced syscall.Stat_t
	if err := syscall.Fstat(int(stage.Fd()), &synced); err != nil {
		return err
	}
	staged, err := readMainImage(stage.Name())
	if err != nil || !sameMainStat(synced, staged.stat) || !bytes.Equal(staged.raw, out) {
		return errForeignMain
	}
	if err := stage.Close(); err != nil {
		return err
	}
	latest, err := readMainImage(path)
	if err != nil || !sameMainStat(latest.stat, before.stat) || !bytes.Equal(latest.raw, before.raw) || !stillNamed(lock) || !stillNamed(dir) {
		return errForeignMain
	}
	if err := os.Rename(stage.Name(), path); err != nil {
		return err
	}
	// After rename never roll back an unconfirmed publication. Keep this
	// process closed to further writes until an operator can reconcile it.
	p.mainUnconfirmed = true
	if err := p.syncMain(dir); err != nil {
		return fmt.Errorf("%w: sync directory: %v", errMainOutcome, err)
	}
	readback, err := readMainImage(path)
	if err != nil || !bytes.Equal(readback.raw, out) || readback.stat.Ino != staged.stat.Ino || readback.stat.Dev != staged.stat.Dev ||
		readback.stat.Mode != before.stat.Mode || readback.stat.Uid != before.stat.Uid || readback.stat.Gid != before.stat.Gid ||
		!stillNamed(lock) || !stillNamed(dir) {
		return errMainOutcome
	}
	p.mainUnconfirmed = false
	return nil
}

// buildConfigClients renders the VLESS clients array. Flow is added only when
// non-empty, matching the panel's configGenerator.buildXrayClients output and
// the gRPC AddUser path (which sends per-inbound flow).
func buildConfigClients(users []*User, flow string) []any {
	clients := make([]any, 0, len(users))
	for _, u := range users {
		c := map[string]any{
			"id":    u.ID,
			"email": u.Email,
			"level": 0,
		}
		if flow != "" {
			c["flow"] = flow
		}
		clients = append(clients, c)
	}
	return clients
}

// clientsEqual compares two clients arrays as sets of (id, email, flow),
// ignoring order and the always-zero level. This avoids false "changed"
// verdicts from JSON number typing (float64) or key ordering.
func clientsEqual(existing, desired []any) bool {
	if len(existing) != len(desired) {
		return false
	}
	set := make(map[configClientKey]struct{}, len(existing))
	for _, c := range existing {
		m, ok := c.(map[string]any)
		if !ok {
			return false
		}
		set[clientKey(m)] = struct{}{}
	}
	for _, c := range desired {
		m, ok := c.(map[string]any)
		if !ok {
			return false
		}
		if _, ok := set[clientKey(m)]; !ok {
			return false
		}
	}
	return true
}

type configClientKey struct{ id, email, flow string }

func clientKey(m map[string]any) configClientKey {
	id, _ := m["id"].(string)
	email, _ := m["email"].(string)
	flow, _ := m["flow"].(string)
	return configClientKey{id, email, flow}
}

// atomicWriteFile writes data to a temp file in the same directory, fsyncs it,
// then renames it over the target so a crash/power loss never leaves a partial
// config.json.
func atomicWriteFile(path string, data []byte) error {
	return atomicWriteMode(path, data, 0644)
}

func atomicWriteMode(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once renamed away

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp -> %s: %w", path, err)
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}
