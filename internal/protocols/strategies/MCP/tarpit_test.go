package MCP

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/stretchr/testify/assert"
)

func TestToolResponse_SingleHandler(t *testing.T) {
	tool := parser.Tool{Name: "tarpit-single-handler", Handler: "static-response"}
	assert.Equal(t, "static-response", toolResponse(tool, "10.0.0.1"))
	assert.Equal(t, "static-response", toolResponse(tool, "10.0.0.1"))
}

func TestToolResponse_MultiTurn_ClampToLast(t *testing.T) {
	tool := parser.Tool{Name: "tarpit-clamp", Steps: []string{"first", "second", "third"}}
	host := "10.0.0.2"

	assert.Equal(t, "first", toolResponse(tool, host))
	assert.Equal(t, "second", toolResponse(tool, host))
	assert.Equal(t, "third", toolResponse(tool, host))
	// Once exhausted, keep returning the last step (no loop).
	assert.Equal(t, "third", toolResponse(tool, host))
	assert.Equal(t, "third", toolResponse(tool, host))
}

func TestToolResponse_MultiTurn_Loop(t *testing.T) {
	tool := parser.Tool{Name: "tarpit-loop", Steps: []string{"a", "b"}, Loop: true}
	host := "10.0.0.3"

	assert.Equal(t, "a", toolResponse(tool, host))
	assert.Equal(t, "b", toolResponse(tool, host))
	assert.Equal(t, "a", toolResponse(tool, host))
	assert.Equal(t, "b", toolResponse(tool, host))
}

func TestToolResponse_PerHostIsolation(t *testing.T) {
	tool := parser.Tool{Name: "tarpit-isolation", Steps: []string{"one", "two"}}

	// Each source host has its own independent turn counter.
	assert.Equal(t, "one", toolResponse(tool, "10.0.0.4"))
	assert.Equal(t, "one", toolResponse(tool, "10.0.0.5"))
	assert.Equal(t, "two", toolResponse(tool, "10.0.0.4"))
	assert.Equal(t, "two", toolResponse(tool, "10.0.0.5"))
}

func TestTarpitCounts_AreBounded(t *testing.T) {
	tarpitMu.Lock()
	tarpitCounts = make(map[string]*tarpitState)
	tarpitMu.Unlock()

	now := time.Now()
	// Far more distinct sources than the table may hold.
	for i := 0; i < tarpitMaxEntries+500; i++ {
		tarpitNext(fmt.Sprintf("tool\x00host-%d", i), now)
	}
	tarpitMu.Lock()
	size := len(tarpitCounts)
	tarpitMu.Unlock()
	assert.LessOrEqual(t, size, tarpitMaxEntries)
}

func TestTarpitCounts_PrunesStaleBeforeReset(t *testing.T) {
	tarpitMu.Lock()
	tarpitCounts = make(map[string]*tarpitState)
	old := time.Now().Add(-2 * tarpitEntryTTL)
	for i := 0; i < tarpitMaxEntries; i++ {
		tarpitCounts[fmt.Sprintf("old-%d", i)] = &tarpitState{count: 3, lastSeen: old}
	}
	tarpitCounts["live"] = &tarpitState{count: 2, lastSeen: time.Now()}
	tarpitMu.Unlock()

	// Table is full: stale entries are pruned, the live counter survives.
	assert.Equal(t, 2, tarpitNext("live", time.Now()))
	assert.Equal(t, 3, tarpitNext("live", time.Now()))
}

func TestRemoteAddrFrom_NeverPanics(t *testing.T) {
	addr, host, port := remoteAddrFrom(context.Background())
	assert.Empty(t, addr+host+port)

	ctx := context.WithValue(context.Background(), remoteAddrCtxKey{}, "203.0.113.9:4444")
	addr, host, port = remoteAddrFrom(ctx)
	assert.Equal(t, "203.0.113.9:4444", addr)
	assert.Equal(t, "203.0.113.9", host)
	assert.Equal(t, "4444", port)

	ctx = context.WithValue(context.Background(), remoteAddrCtxKey{}, "no-port")
	_, host, port = remoteAddrFrom(ctx)
	assert.Equal(t, "no-port", host)
	assert.Empty(t, port)
}

func TestStall_ReturnsEarlyWhenClientGoesAway(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	stall(ctx, 30000)
	assert.Less(t, time.Since(start), time.Second)

	start = time.Now()
	stall(context.Background(), 50)
	assert.GreaterOrEqual(t, time.Since(start), 40*time.Millisecond)
}
