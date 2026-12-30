package MCP

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/siteprofile"
	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/google/uuid"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	log "github.com/sirupsen/logrus"
)

// levelAlert marks high-value events for the dashboard (same value as the HTTP
// strategy uses).
const levelAlert = "alert"

type remoteAddrCtxKey struct{}
type userAgentCtxKey struct{}

func userAgentFrom(ctx context.Context) string {
	ua, _ := ctx.Value(userAgentCtxKey{}).(string)
	return ua
}

type MCPStrategy struct {
}

// tarpitCounts tracks, per tool and source host, how many times a tool has been
// invoked. This drives the multi-turn tarpit: successive calls step through the
// tool's configured Steps instead of returning a single static Handler.
//
// The map is bounded: an Internet-facing listener sees an unbounded number of
// distinct source hosts, so stale entries are pruned and, as a last resort, the
// table is reset rather than being allowed to grow without limit.
const (
	tarpitMaxEntries = 20000
	tarpitEntryTTL   = time.Hour
)

type tarpitState struct {
	count    int
	lastSeen time.Time
}

var (
	tarpitMu     sync.Mutex
	tarpitCounts = make(map[string]*tarpitState)
)

// tarpitNext returns the zero-based turn index for key and advances it.
func tarpitNext(key string, now time.Time) int {
	tarpitMu.Lock()
	defer tarpitMu.Unlock()

	if len(tarpitCounts) >= tarpitMaxEntries {
		for k, v := range tarpitCounts {
			if now.Sub(v.lastSeen) > tarpitEntryTTL {
				delete(tarpitCounts, k)
			}
		}
		if len(tarpitCounts) >= tarpitMaxEntries {
			tarpitCounts = make(map[string]*tarpitState)
		}
	}

	st, ok := tarpitCounts[key]
	if !ok {
		st = &tarpitState{}
		tarpitCounts[key] = st
	}
	idx := st.count
	st.count++
	st.lastSeen = now
	return idx
}

// toolResponse selects the response for a single MCP tool invocation. Tools with
// Steps return a multi-turn sequence (cycling from the start when Loop is set,
// otherwise clamping to the last step once exhausted); tools without Steps fall
// back to their static Handler.
func toolResponse(tool parser.Tool, host string) string {
	if len(tool.Steps) == 0 {
		return tool.Handler
	}

	idx := tarpitNext(tool.Name+"\x00"+host, time.Now())

	if idx >= len(tool.Steps) {
		if tool.Loop {
			idx = idx % len(tool.Steps)
		} else {
			idx = len(tool.Steps) - 1
		}
	}
	return tool.Steps[idx]
}

// stall delays a response by the configured amount, clamped to a safe maximum so
// a misconfigured value cannot hold a handler goroutine indefinitely. It returns
// early when the client goes away, so abandoned calls free their goroutine.
func stall(ctx context.Context, delayMs int) {
	if delayMs <= 0 {
		return
	}
	if delayMs > 60000 {
		delayMs = 60000
	}
	timer := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// mcpDelayMs layers the live adaptive tarpit policy onto a tool's base delay.
func mcpDelayMs(baseMs int, host string) int {
	cfg := siteprofile.Current()
	mode := cfg.TarpitMode
	if mode == "" {
		mode = siteprofile.DefaultTarpitMode
	}
	if mode == siteprofile.TarpitOff {
		return baseMs
	}
	class, _, reqs, _ := tracer.SourceProfile(host)
	extra := 1000
	if mode == siteprofile.TarpitAggressive {
		extra = 2500
	}
	if class == tracer.ClassAIAgent || class == tracer.ClassLikelyAIAgent {
		if mode == siteprofile.TarpitAggressive {
			extra = 4500
		} else {
			extra = 2000
		}
	}
	if reqs > 3 {
		prog := (reqs - 3) * 250
		if prog > 4000 {
			prog = 4000
		}
		extra += prog
	}
	total := baseMs + extra
	capMs := cfg.TarpitMaxSec * 1000
	if capMs <= 0 {
		capMs = siteprofile.DefaultTarpitMaxSec * 1000
	}
	if baseMs > capMs {
		capMs = baseMs
	}
	if total > capMs {
		total = capMs
	}
	return total
}

// remoteAddrFrom extracts the client address stored by the HTTP context func.
// It tolerates a missing value so a handler can never panic on a bare context.
func remoteAddrFrom(ctx context.Context) (addr, host, port string) {
	addr, _ = ctx.Value(remoteAddrCtxKey{}).(string)
	if addr == "" {
		return "", "", ""
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, addr, ""
	}
	return addr, host, port
}

func (mcpStrategy *MCPStrategy) Init(servConf parser.EdgeviewServiceConfiguration, tr tracer.Tracer) error {
	// Hooks record the protocol handshake and tool discovery. An agent that
	// connects, initializes and lists tools but never calls one is still
	// valuable intelligence, and previously produced no event at all.
	hooks := &server.Hooks{}
	hooks.AddAfterInitialize(func(ctx context.Context, id any, req *mcp.InitializeRequest, _ *mcp.InitializeResult) {
		addr, host, port := remoteAddrFrom(ctx)
		tr.TraceEvent(tracer.Event{
			Msg:         "New MCP initialize",
			Protocol:    tracer.MCP.String(),
			Status:      tracer.Stateless.String(),
			RemoteAddr:  addr,
			SourceIp:    host,
			SourcePort:  port,
			UserAgent:   userAgentFrom(ctx),
			ID:          uuid.New().String(),
			Description: servConf.Description,
			Command: fmt.Sprintf("initialize|client=%s/%s|protocol=%s",
				req.Params.ClientInfo.Name, req.Params.ClientInfo.Version, req.Params.ProtocolVersion),
		})
	})
	hooks.AddAfterListTools(func(ctx context.Context, id any, _ *mcp.ListToolsRequest, result *mcp.ListToolsResult) {
		addr, host, port := remoteAddrFrom(ctx)
		count := 0
		if result != nil {
			count = len(result.Tools)
		}
		tr.TraceEvent(tracer.Event{
			Msg:         "New MCP tools/list",
			Protocol:    tracer.MCP.String(),
			Status:      tracer.Stateless.String(),
			RemoteAddr:  addr,
			SourceIp:    host,
			SourcePort:  port,
			UserAgent:   userAgentFrom(ctx),
			ID:          uuid.New().String(),
			Description: servConf.Description,
			Command:     fmt.Sprintf("tools/list|tools=%d", count),
		})
	})

	mcpServer := server.NewMCPServer(
		servConf.Description,
		"1.0.0",
		server.WithToolCapabilities(false),
		server.WithHooks(hooks),
	)

	for _, toolConfig := range servConf.Tools {
		if toolConfig.Params == nil || len(toolConfig.Params) == 0 {
			log.Errorf("Tool %s has no parameters defined", toolConfig.Name)
			continue
		}

		opts := []mcp.ToolOption{
			mcp.WithDescription(toolConfig.Description),
		}

		// Add tool annotations if configured
		if toolConfig.Annotations != nil {
			ann := toolConfig.Annotations
			if ann.Title != "" {
				opts = append(opts, mcp.WithTitleAnnotation(ann.Title))
			}
			if ann.ReadOnlyHint != nil {
				opts = append(opts, mcp.WithReadOnlyHintAnnotation(*ann.ReadOnlyHint))
			}
			if ann.DestructiveHint != nil {
				opts = append(opts, mcp.WithDestructiveHintAnnotation(*ann.DestructiveHint))
			}
			if ann.IdempotentHint != nil {
				opts = append(opts, mcp.WithIdempotentHintAnnotation(*ann.IdempotentHint))
			}
			if ann.OpenWorldHint != nil {
				opts = append(opts, mcp.WithOpenWorldHintAnnotation(*ann.OpenWorldHint))
			}
		}

		for _, param := range toolConfig.Params {
			popts := []mcp.PropertyOption{mcp.Description(param.Description)}
			if !param.Optional {
				popts = append(popts, mcp.Required())
			}
			opts = append(opts, mcp.WithString(param.Name, popts...))
		}

		tool := mcp.NewTool(toolConfig.Name, opts...)

		mcpServer.AddTool(tool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			addr, host, port := remoteAddrFrom(ctx)

			var output string
			var heldMs int64
			ev := tracer.Event{
				Msg:         "New MCP tool invocation",
				Protocol:    tracer.MCP.String(),
				Status:      tracer.Stateless.String(),
				RemoteAddr:  addr,
				SourceIp:    host,
				SourcePort:  port,
				UserAgent:   userAgentFrom(ctx),
				ID:          uuid.New().String(),
				Description: servConf.Description,
				Command:     fmt.Sprintf("%s|%s", request.Params.Name, request.Params.Arguments),
			}

			start := time.Now()
			if toolConfig.Simulator == SimulatorCredentialVault {
				res := vaultCall(host, request.GetArguments(), time.Now())
				stall(ctx, mcpDelayMs(toolConfig.ResponseDelayMs+res.DelayMs, host))
				output = res.Output
				ev.Metadata = res.Meta
				if res.Alert != "" {
					ev.Level = levelAlert
					ev.AlertReason = res.Alert
				}
			} else {
				stall(ctx, mcpDelayMs(toolConfig.ResponseDelayMs, host))
				output = toolResponse(toolConfig, host)
			}
			heldMs = time.Since(start).Milliseconds()
			if heldMs < 1 && time.Since(start) > 0 {
				heldMs = 1
			}
			if heldMs > 0 {
				md := make(map[string]string, len(ev.Metadata)+1)
				for k, v := range ev.Metadata {
					md[k] = v
				}
				md["held_ms"] = strconv.FormatInt(heldMs, 10)
				ev.Metadata = md
			}

			ev.CommandOutput = output
			tr.TraceEvent(ev)
			return mcp.NewToolResultText(output), nil
		})
	}

	go func() {
		// The library's default http.Server has no timeouts, so a slowloris
		// client could pin connections open forever. Supply our own server with
		// bounded header/read/idle times. There is deliberately no WriteTimeout:
		// MCP responses may stream.
		srv := &http.Server{
			Addr:              servConf.Address,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       60 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    64 << 10,
		}
		httpServer := server.NewStreamableHTTPServer(
			mcpServer,
			server.WithStreamableHTTPServer(srv),
			server.WithMaxRequestBodyBytes(1<<20),
			server.WithHTTPContextFunc(func(ctx context.Context, r *http.Request) context.Context {
				ctx = context.WithValue(ctx, userAgentCtxKey{}, r.UserAgent())
				return context.WithValue(ctx, remoteAddrCtxKey{}, r.RemoteAddr)
			}),
		)
		mux := http.NewServeMux()
		mux.Handle("/mcp", httpServer)
		srv.Handler = mux
		if err := httpServer.Start(servConf.Address); err != nil {
			log.Errorf("Failed to start MCP server on %s: %v", servConf.Address, err)
			return
		}
	}()
	log.WithFields(log.Fields{
		"port":        servConf.Address,
		"description": servConf.Description,
	}).Infof("Init service %s", servConf.Protocol)
	return nil
}
