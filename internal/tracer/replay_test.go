package tracer

import (
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAllLogFiles_FindsSubdirsRotationsAndGzipOldestFirst(t *testing.T) {
	dir := t.TempDir()
	hist := filepath.Join(dir, "history", "prev")
	require.NoError(t, os.MkdirAll(hist, 0o755))

	write := func(rel string, age time.Duration) string {
		p := filepath.Join(dir, rel)
		require.NoError(t, os.WriteFile(p, []byte("{}\n"), 0o600))
		mt := time.Now().Add(-age)
		require.NoError(t, os.Chtimes(p, mt, mt))
		return p
	}

	fHistOld := write(filepath.Join("history", "prev", "edgeview.log.2"), 72*time.Hour)
	fHistNew := write(filepath.Join("history", "prev", "edgeview.log"), 48*time.Hour)
	fRot4 := write("edgeview.log.4.gz", 36*time.Hour)
	fRot2 := write("edgeview.log.2", 24*time.Hour)
	fRot1 := write("edgeview.log.1", 12*time.Hour)
	fLive := write("edgeview.log", time.Hour)
	// Non-log files must be skipped.
	write("edgeview-ips.json", 10*time.Hour)
	write(".DS_Store", 10*time.Hour)

	got := AllLogFiles(fLive)
	assert.Equal(t, []string{fHistOld, fHistNew, fRot4, fRot2, fRot1, fLive}, got)
}

func TestReplayLogFile_SupportsGzipDockerWrapperAndTopLevelTime(t *testing.T) {
	dir := t.TempDir()

	evPlain, err := json.Marshal(map[string]any{
		"msg":  "New Event",
		"time": "2026-12-10T08:00:00Z",
		"event": Event{
			ID: "ev-top-time", Protocol: "HTTP", SourceIp: "203.0.113.10", RequestURI: "/.env",
		},
	})
	require.NoError(t, err)

	exPlain, err := json.Marshal(map[string]any{
		"msg":  "New Exchange",
		"time": "2026-12-10T08:00:01Z",
		"exchange": Exchange{
			EventID: "ev-top-time", Protocol: "HTTP", Source: "203.0.113.10", RespBytes: 512, HeldMs: 250,
		},
	})
	require.NoError(t, err)

	innerEv, err := json.Marshal(map[string]any{
		"msg": "New Event",
		"event": Event{
			ID: "ev-docker", DateTime: "2026-12-11T09:00:00Z", Protocol: "MCP", SourceIp: "203.0.113.20", Command: "list_secrets",
		},
	})
	require.NoError(t, err)
	dockerLine, err := json.Marshal(map[string]any{
		"log":    string(innerEv) + "\n",
		"stream": "stdout",
		"time":   "2026-12-11T09:00:00.123Z",
	})
	require.NoError(t, err)

	gzPath := filepath.Join(dir, "edgeview.log.4.gz")
	f, err := os.Create(gzPath)
	require.NoError(t, err)
	zw := gzip.NewWriter(f)
	_, err = zw.Write([]byte(string(evPlain) + "\n" + string(exPlain) + "\n" + string(dockerLine) + "\n"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	require.NoError(t, f.Close())

	var events []Event
	var exchanges []Exchange
	n, err := ReplayLogFile(gzPath,
		func(e Event) { events = append(events, e) },
		func(x Exchange) { exchanges = append(exchanges, x) },
	)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	require.Len(t, events, 2)
	assert.Equal(t, "ev-top-time", events[0].ID)
	assert.Equal(t, "2026-12-10T08:00:00Z", events[0].DateTime)
	assert.Equal(t, "ev-docker", events[1].ID)
	assert.Equal(t, "MCP", events[1].Protocol)
	require.Len(t, exchanges, 1)
	assert.Equal(t, "ev-top-time", exchanges[0].EventID)
	assert.Equal(t, "2026-12-10T08:00:01Z", exchanges[0].Time)
	assert.Equal(t, int64(250), exchanges[0].HeldMs)
}

func TestSessionReplayer_EnrichesLegacyEventsOnly(t *testing.T) {
	r := NewSessionReplayer()
	legacy := r.Observe(Event{
		ID: "legacy-1", DateTime: "2026-12-01T10:00:00Z", Protocol: "HTTP",
		SourceIp: "203.0.113.88", RequestURI: "/.env", UserAgent: "curl/8.0",
	})
	assert.NotEmpty(t, legacy.Metadata["agent_class"])
	assert.NotEmpty(t, legacy.Metadata["session_stage"])

	tagged := r.Observe(Event{
		ID: "tagged-1", DateTime: "2026-12-01T10:01:00Z", Protocol: "HTTP",
		SourceIp: "203.0.113.88", RequestURI: "/", Metadata: map[string]string{
			"agent_class": "ai_agent", "session_stage": "post_exploitation",
		},
	})
	assert.Equal(t, "ai_agent", tagged.Metadata["agent_class"])
	assert.Equal(t, "post_exploitation", tagged.Metadata["session_stage"])
}
