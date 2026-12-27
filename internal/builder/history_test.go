package builder

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func logLine(t *testing.T, e tracer.Event) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"event": e, "level": "info", "msg": "New Event", "status": e.Status})
	require.NoError(t, err)
	return string(b) + "\n"
}

func TestLoadHistory_RestoresEventsAndSessionsAcrossRestart(t *testing.T) {
	tracer.GetInstance(func(tracer.Event) {})
	dir := t.TempDir()
	path := filepath.Join(dir, "edgeview.log")

	agent := func(i int, ts string) tracer.Event {
		return tracer.Event{
			DateTime: ts, Protocol: "HTTP", SourceIp: "203.0.113.77", RemoteAddr: "203.0.113.77:1",
			HTTPMethod: "GET", RequestURI: fmt.Sprintf("/llms.txt?i=%d", i), UserAgent: "artex-agent/1.0",
			Level: "alert", AlertReason: "蜜罐假凭证: /llms.txt",
		}
	}

	// Rotated copy (older) and live file (newer), plus noise lines that must be skipped.
	old := logLine(t, agent(1, "2026-12-01T10:00:00Z")) +
		`{"level":"info","msg":"Init service","port":":80"}` + "\n"
	cur := "not json at all\n" +
		logLine(t, agent(2, "2026-12-01T10:00:20Z")) +
		logLine(t, agent(3, "2026-12-01T10:00:40Z")) +
		`{"event":{"DateTime":""},"msg":"New Event"}` + "\n" // no timestamp: ignored
	require.NoError(t, os.WriteFile(path+".1", []byte(old), 0o600))
	require.NoError(t, os.WriteFile(path, []byte(cur), 0o600))

	n, err := loadHistory(path, 1000)
	require.NoError(t, err)
	assert.Equal(t, 3, n)

	var got []string
	for _, e := range tracer.SnapshotEvents() { // newest first
		if e.SourceIp == "203.0.113.77" {
			got = append(got, e.RequestURI)
		}
	}
	assert.Equal(t, []string{"/llms.txt?i=3", "/llms.txt?i=2", "/llms.txt?i=1"}, got)

	var found bool
	for _, s := range tracer.SnapshotSessions() {
		if s.Source == "203.0.113.77" {
			found = true
			assert.Equal(t, 3, s.Requests)
			assert.Contains(t, s.Signals, "discovery_docs")
			assert.Equal(t, "2026-12-01T10:00:00Z", s.FirstSeen)
		}
	}
	assert.True(t, found, "session profile must be rebuilt from the log")
}

func TestLoadHistory_KeepsOnlyNewestAndToleratesMissingFiles(t *testing.T) {
	tracer.GetInstance(func(tracer.Event) {})
	path := filepath.Join(t.TempDir(), "edgeview.log")

	var sb strings.Builder
	for i := 0; i < 25; i++ {
		sb.WriteString(logLine(t, tracer.Event{
			DateTime: fmt.Sprintf("2026-12-02T10:00:%02dZ", i), Protocol: "HTTP",
			SourceIp: "198.51.100.200", RemoteAddr: "198.51.100.200:9", RequestURI: fmt.Sprintf("/p%d", i),
		}))
	}
	require.NoError(t, os.WriteFile(path, []byte(sb.String()), 0o600))

	n, err := loadHistory(path, 5)
	require.NoError(t, err)
	assert.Equal(t, 25, n)

	var uris []string
	for _, e := range tracer.SnapshotEvents() {
		if e.SourceIp == "198.51.100.200" {
			uris = append(uris, e.RequestURI)
		}
	}
	assert.Equal(t, []string{"/p24", "/p23", "/p22", "/p21", "/p20"}, uris)

	// Nothing to read is fine.
	n, err = loadHistory(filepath.Join(t.TempDir(), "absent.log"), 10)
	assert.NoError(t, err)
	assert.Zero(t, n)
}
