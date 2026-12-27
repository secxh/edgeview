package tracer

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIPRegistry_ObserveAndReplayAreIdempotent(t *testing.T) {
	r := newIPRegistry()
	r.observe("203.0.113.1", "2026-12-08T10:00:00Z")
	r.observe("203.0.113.1", "2026-12-08T10:00:10Z")
	// Replaying an older event (e.g. log replay over a persisted copy) must not
	// count again, but may lower first-seen.
	r.observe("203.0.113.1", "2026-12-08T10:00:10Z")
	r.observe("203.0.113.1", "2026-12-08T09:00:00Z")
	r.observe("", "2026-12-08T10:00:00Z")

	snap := r.snapshot()
	require.Len(t, snap, 1)
	assert.Equal(t, 2, snap[0].Hits)
	assert.Equal(t, "2026-12-08T09:00:00Z", snap[0].FirstSeen)
	assert.Equal(t, "2026-12-08T10:00:10Z", snap[0].LastSeen)
}

func TestIPRegistry_BoundedAndOrdered(t *testing.T) {
	r := newIPRegistry()
	for i := 0; i < ipRegistryMax+10; i++ {
		r.observe(ipN(i), time.Unix(int64(1_700_000_000+i), 0).UTC().Format(time.RFC3339))
	}
	snap := r.snapshot()
	assert.LessOrEqual(t, len(snap), ipRegistryMax)
	assert.Equal(t, ipN(ipRegistryMax+9), snap[0].IP, "most recently seen first")
}

func ipN(i int) string {
	return "10." + itoa(i>>16&255) + "." + itoa(i>>8&255) + "." + itoa(i&255)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestIPRegistry_PersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "edgeview-ips.json")
	a := newIPRegistry()
	a.observe("198.51.100.1", "2026-12-08T10:00:00Z")
	a.observe("198.51.100.2", "2026-12-08T11:00:00Z")
	require.NoError(t, a.save(path))

	b := newIPRegistry()
	require.NoError(t, b.load(path))
	// Log replay over the loaded file does not double-count.
	b.observe("198.51.100.1", "2026-12-08T10:00:00Z")
	b.observe("198.51.100.3", "2026-12-08T12:00:00Z")

	got := map[string]int{}
	for _, rec := range b.snapshot() {
		got[rec.IP] = rec.Hits
	}
	assert.Equal(t, map[string]int{"198.51.100.1": 1, "198.51.100.2": 1, "198.51.100.3": 1}, got)

	// Missing file is not an error.
	assert.NoError(t, newIPRegistry().load(filepath.Join(t.TempDir(), "none.json")))
}

func TestIsAlertEvent(t *testing.T) {
	assert.True(t, IsAlertEvent(Event{Protocol: "HTTP", Level: "alert"}))
	assert.False(t, IsAlertEvent(Event{Protocol: "HTTP"}))
	assert.True(t, IsAlertEvent(Event{Protocol: "SSH"}))
}

func TestLoadIPRegistries_MergesSubdirectories(t *testing.T) {
	dir := t.TempDir()
	histDir := filepath.Join(dir, "history", "prev")
	require.NoError(t, os.MkdirAll(histDir, 0o755))

	a := newIPRegistry()
	a.observe("198.51.100.10", "2026-12-01T10:00:00Z")
	a.observe("198.51.100.11", "2026-12-02T10:00:00Z")
	require.NoError(t, a.save(filepath.Join(histDir, "edgeview-ips.json")))

	b := newIPRegistry()
	b.observe("198.51.100.10", "2026-12-05T10:00:00Z")
	b.observe("198.51.100.12", "2026-12-06T10:00:00Z")
	require.NoError(t, b.save(filepath.Join(dir, "edgeview-ips.json")))

	recs, nFiles := LoadIPRegistries(filepath.Join(dir, "edgeview.log"))
	assert.Equal(t, 2, nFiles)
	require.Len(t, recs, 3)

	byIP := map[string]IPRecord{}
	for _, r := range recs {
		byIP[r.IP] = r
	}
	assert.Equal(t, "2026-12-01T10:00:00Z", byIP["198.51.100.10"].FirstSeen)
	assert.Equal(t, "2026-12-05T10:00:00Z", byIP["198.51.100.10"].LastSeen)
	assert.Contains(t, byIP, "198.51.100.11")
	assert.Contains(t, byIP, "198.51.100.12")
}
