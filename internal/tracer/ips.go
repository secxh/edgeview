package tracer

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// Hit-IP registry.
//
// The dashboard's event list is a bounded ring buffer, so counting unique IPs
// from it gives a number that shrinks as a noisy source (one flooder can send
// tens of thousands of requests) pushes everybody else out. The registry keeps
// every source that ever produced an alert-level event instead, independent of
// the ring buffer. It is bounded, restored from the event log at startup and
// persisted to a small JSON file so it also survives log rotation.

const (
	ipRegistryMax     = 50000
	ipRegistryVersion = 1
)

// IsAlertEvent reports whether an event is a "hit" worth surfacing: HTTP
// requests rely on the classifier's Level; any other protocol (SSH/TCP/TELNET/
// MCP) counts because a connection to a non-HTTP decoy port is an active probe.
func IsAlertEvent(e Event) bool {
	if e.Level == "alert" {
		return true
	}
	return e.Protocol != "" && e.Protocol != HTTP.String()
}

// IPRecord is one source that hit the honeypot.
type IPRecord struct {
	IP        string `json:"ip"`
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
	Hits      int    `json:"hits"`
}

type ipRegistry struct {
	mu    sync.Mutex
	ips   map[string]*IPRecord
	dirty bool
}

func newIPRegistry() *ipRegistry {
	return &ipRegistry{ips: make(map[string]*IPRecord)}
}

// observe records one alert event from ip at ts (RFC3339 UTC). An event at or
// before the record's last-seen time is treated as already counted, so replaying
// the log on top of a persisted registry does not double-count.
func (r *ipRegistry) observe(ip, ts string) {
	if ip == "" || ts == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	rec, ok := r.ips[ip]
	if !ok {
		if len(r.ips) >= ipRegistryMax {
			r.evictOldestLocked()
		}
		r.ips[ip] = &IPRecord{IP: ip, FirstSeen: ts, LastSeen: ts, Hits: 1}
		r.dirty = true
		return
	}
	if ts < rec.FirstSeen {
		rec.FirstSeen = ts
		r.dirty = true
	}
	if ts > rec.LastSeen {
		rec.LastSeen = ts
		rec.Hits++
		r.dirty = true
	}
}

// evictOldestLocked drops the least recently seen 10% so a full registry does
// not pay an O(n) scan on every new address.
func (r *ipRegistry) evictOldestLocked() {
	all := make([]*IPRecord, 0, len(r.ips))
	for _, rec := range r.ips {
		all = append(all, rec)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].LastSeen < all[j].LastSeen })
	for _, rec := range all[:len(all)/10+1] {
		delete(r.ips, rec.IP)
	}
	r.dirty = true
}

// snapshot returns the records, most recently seen first.
func (r *ipRegistry) snapshot() []IPRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]IPRecord, 0, len(r.ips))
	for _, rec := range r.ips {
		out = append(out, *rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen != out[j].LastSeen {
			return out[i].LastSeen > out[j].LastSeen
		}
		return out[i].IP < out[j].IP
	})
	return out
}

type ipFile struct {
	Version int        `json:"version"`
	IPs     []IPRecord `json:"ips"`
}

func (r *ipRegistry) load(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var f ipFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, rec := range f.IPs {
		if rec.IP == "" || len(r.ips) >= ipRegistryMax {
			continue
		}
		c := rec
		if cur, ok := r.ips[c.IP]; ok {
			if c.FirstSeen != "" && (cur.FirstSeen == "" || c.FirstSeen < cur.FirstSeen) {
				cur.FirstSeen = c.FirstSeen
			}
			if c.LastSeen > cur.LastSeen {
				cur.LastSeen = c.LastSeen
			}
			if c.Hits > cur.Hits {
				cur.Hits = c.Hits
			}
			continue
		}
		r.ips[c.IP] = &c
	}
	return nil
}

// save writes the registry atomically (temp file + rename) when it changed.
func (r *ipRegistry) save(path string) error {
	r.mu.Lock()
	if !r.dirty {
		r.mu.Unlock()
		return nil
	}
	r.dirty = false
	r.mu.Unlock()

	data, err := json.Marshal(ipFile{Version: ipRegistryVersion, IPs: r.snapshot()})
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		r.markDirty()
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		r.markDirty()
		return err
	}
	return nil
}

func (r *ipRegistry) markDirty() {
	r.mu.Lock()
	r.dirty = true
	r.mu.Unlock()
}

// SnapshotIPs returns every source that hit the honeypot (alert-level events),
// most recently seen first. Safe for concurrent use.
func SnapshotIPs() []IPRecord {
	if singleton == nil || singleton.ips == nil {
		return nil
	}
	return singleton.ips.snapshot()
}

// StartIPPersistence loads the registry file at path (if any), then saves it
// every interval while it changes. The returned function stops the loop and
// writes a final copy. A no-op when path is empty or the tracer does not exist.
func StartIPPersistence(path string, interval time.Duration) (stop func()) {
	if singleton == nil || singleton.ips == nil || path == "" {
		return func() {}
	}
	reg := singleton.ips
	if err := reg.load(path); err != nil {
		log.Warnf("Hit-IP registry %s not loaded: %s", path, err.Error())
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		log.Warnf("Hit-IP registry directory: %s", err.Error())
	}

	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := reg.save(path); err != nil {
					log.Warnf("Hit-IP registry not saved: %s", err.Error())
				}
			case <-done:
				if err := reg.save(path); err != nil {
					log.Warnf("Hit-IP registry not saved: %s", err.Error())
				}
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			<-finished
		})
	}
}

// AllIPRegistryFiles discovers every edgeview-ips.json registry file inside
// filepath.Dir(logPath) and its subdirectories (such as logs/history/), in
// deterministic order.
func AllIPRegistryFiles(logPath string) []string {
	if logPath == "" {
		return nil
	}
	dir := filepath.Dir(filepath.Clean(logPath))
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if p != dir && strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(name, ".") || !d.Type().IsRegular() {
			return nil
		}
		if strings.EqualFold(name, "edgeview-ips.json") {
			out = append(out, filepath.Clean(p))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// LoadIPRegistries loads and merges every edgeview-ips.json file under the
// log directory, returning the unified IPRecord list (most recently seen first)
// and the number of registry files read.
func LoadIPRegistries(logPath string) ([]IPRecord, int) {
	files := AllIPRegistryFiles(logPath)
	if len(files) == 0 {
		return nil, 0
	}
	reg := newIPRegistry()
	loaded := 0
	for _, f := range files {
		if err := reg.load(f); err != nil {
			log.Warnf("Hit-IP registry %s not loaded for backfill: %s", f, err.Error())
			continue
		}
		loaded++
	}
	return reg.snapshot(), loaded
}
