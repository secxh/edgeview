package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/edgeview/edgeview/v3/internal/insight"
	"github.com/edgeview/edgeview/v3/internal/tracer"
)

// Integration tests need a throwaway PostgreSQL:
//
//	EDGEVIEW_TEST_PG_DSN=postgres://edgeview@127.0.0.1:54329/edgeview_test?sslmode=disable
func testStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("EDGEVIEW_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("EDGEVIEW_TEST_PG_DSN not set")
	}
	s, err := Open(Config{DSN: dsn, FlushInterval: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if !s.WaitReady(15 * time.Second) {
		t.Fatal("store not ready")
	}
	for _, tbl := range []string{"events", "exchanges", "sources"} {
		if _, err := s.pool.Exec(context.Background(), "TRUNCATE "+tbl); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func ev(id, ip string, at time.Time, stage, class string, score int) tracer.Event {
	return tracer.Event{
		ID: id, DateTime: at.UTC().Format(time.RFC3339), Protocol: "HTTP", SourceIp: ip, SourcePort: "4444",
		Description: "WordPress", HTTPMethod: "GET", RequestURI: "/wp-login.php?x=1", UserAgent: "artex/1.0",
		Level: "alert", AlertReason: "敏感路径: /wp-login.php", Handler: "wp-login",
		Metadata: map[string]string{"session_stage": stage, "agent_class": class,
			"agent_score": fmt.Sprint(score), "agent_signals": "fast,machine-like"},
	}
}

func TestStoreRoundTrip(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	s.AddEvent(ev("e1", "203.0.113.7", now.Add(-3*time.Minute), "recon", "unknown", 10))
	s.AddEvent(ev("e2", "203.0.113.7", now.Add(-2*time.Minute), "credential_access", "likely_ai_agent", 55))
	s.AddEvent(ev("e3", "203.0.113.7", now.Add(-1*time.Minute), "credential_use", "ai_agent", 90))
	s.AddEvent(ev("e4", "2001:db8::1", now.Add(-30*time.Second), "recon", "scanner", 5))
	// noise event with NUL / invalid UTF-8 from the attacker.
	noise := ev("n1", "198.51.100.9", now, "", "", 0)
	noise.Level, noise.AlertReason = "", ""
	noise.RequestURI = "/a\x00b\xff"
	noise.Metadata = nil
	s.AddEvent(noise)
	s.AddExchange(tracer.Exchange{EventID: "e1", Time: now.Add(-3 * time.Minute).Format(time.RFC3339), Protocol: "HTTP",
		Source: "203.0.113.7", Surface: "WordPress", Lure: "wp-login", ReqBytes: 100, RespBytes: 4000, RespStatus: 200, HeldMs: 2500})
	s.AddExchange(tracer.Exchange{EventID: "e3", Time: now.Add(-1 * time.Minute).Format(time.RFC3339), Protocol: "HTTP",
		Source: "203.0.113.7", Surface: "WordPress", Lure: "contact", ReqBytes: 50, RespBytes: 8000, RespStatus: 200, HeldMs: 7500,
		RespPreview: "<html>contact</html>", Model: tracer.ModelFacts{Outcome: tracer.ModelOK, Provider: "ollama", Model: "llama3.2:1b",
			PromptTokens: 210, CompletionTokens: 96, Ms: 1800, Calls: 1}})
	// duplicate must be ignored
	s.AddEvent(ev("e1", "203.0.113.7", now.Add(-3*time.Minute), "recon", "unknown", 10))

	r := insight.ParseRange("24h", time.Now())
	waitFor(t, "events", func() bool {
		o, err := s.Overview(ctx, r)
		return err == nil && o.Events == 5
	})
	// let exchanges land too
	waitFor(t, "exchanges", func() bool {
		o, _ := s.Overview(ctx, r)
		return o.Cost.Exchanges == 2
	})

	o, err := s.Overview(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if o.Alerts != 4 || o.Sources != 2 {
		t.Fatalf("overview alerts=%d sources=%d: %+v", o.Alerts, o.Sources, o)
	}
	if o.ByClass["ai_agent"] != 1 || o.ByClass["scanner"] != 1 {
		t.Fatalf("by_class: %v", o.ByClass)
	}
	if o.Cost.HeldSeconds != 10 || o.Cost.EstTokensRead != 3000 {
		t.Fatalf("cost: %+v", o.Cost)
	}
	if len(o.Trend) == 0 || len(o.Features) == 0 || o.Features[0].Name != "敏感路径" {
		t.Fatalf("trend/features: %v %v", len(o.Trend), o.Features)
	}
	total := 0
	for _, b := range o.Trend {
		total += b.Events
	}
	if total != 5 {
		t.Fatalf("trend total=%d", total)
	}

	pg, err := s.Sources(ctx, insight.SourceFilter{Range: r, Sort: "score"})
	if err != nil {
		t.Fatal(err)
	}
	if pg.Total != 2 || pg.Rows[0].IP != "203.0.113.7" || pg.Rows[0].Class != "ai_agent" ||
		pg.Rows[0].Stage != "credential_use" || pg.Rows[0].AgentScore != 90 {
		t.Fatalf("sources: %+v", pg)
	}
	if len(pg.Rows[0].Spark) != sparkPoints || pg.Rows[0].Cost.HeldSeconds != 10 {
		t.Fatalf("spark/cost: %+v", pg.Rows[0])
	}
	var sum int
	for _, n := range pg.Rows[0].Spark {
		sum += n
	}
	if sum != 3 {
		t.Fatalf("spark sum=%d", sum)
	}
	if f, _ := s.Sources(ctx, insight.SourceFilter{Range: r, Class: "scanner"}); f.Total != 1 || f.Rows[0].IP != "2001:db8::1" {
		t.Fatalf("class filter: %+v", f)
	}
	if f, _ := s.Sources(ctx, insight.SourceFilter{Range: r, Q: "artex"}); f.Total != 2 {
		t.Fatalf("q filter: %+v", f)
	}

	d, ok, err := s.SourceDetail(ctx, "203.0.113.7", r, 1, 300)
	if err != nil || !ok {
		t.Fatalf("detail: ok=%v err=%v", ok, err)
	}
	if len(d.Steps) != 3 || d.Truncated {
		t.Fatalf("steps=%d truncated=%v", len(d.Steps), d.Truncated)
	}
	last := d.Steps[2]
	if last.CumHeldSeconds != 10 || last.CumTokens != 3000 || last.HeldMs != 7500 {
		t.Fatalf("cumulative: %+v", last)
	}
	if len(d.Chain) != 3 || d.Chain[0].Stage != "recon" || d.Chain[2].Stage != "credential_use" {
		t.Fatalf("chain: %+v", d.Chain)
	}
	if len(d.TopLures) == 0 || d.TopLures[0].Name != "wp-login" {
		t.Fatalf("lures: %+v", d.TopLures)
	}
	if d2, _, _ := s.SourceDetail(ctx, "203.0.113.7", r, 2, 2); len(d2.Steps) != 1 || !d2.Truncated || d2.Steps[0].CumTokens != 3000 {
		t.Fatalf("page: %+v", d2.Steps)
	}
	if _, ok, _ := s.SourceDetail(ctx, "not-an-ip", r, 1, 10); ok {
		t.Fatal("bad ip must not be found")
	}
	if _, ok, _ := s.SourceDetail(ctx, "'; drop table events;--", r, 1, 10); ok {
		t.Fatal("injection must not be found")
	}

	ep, err := s.Events(ctx, insight.EventFilter{Range: r, Level: "alert"})
	if err != nil || ep.Total != 4 {
		t.Fatalf("events alert: %+v %v", ep, err)
	}
	if ep, _ = s.Events(ctx, insight.EventFilter{Range: r, Level: "noise"}); ep.Total != 1 || !strings.Contains(ep.Rows[0].URI, "a") {
		t.Fatalf("events noise: %+v", ep)
	}
	if ep, _ = s.Events(ctx, insight.EventFilter{Range: r, Q: "wp-login%"}); ep.Total != 0 {
		t.Fatalf("wildcards must be escaped, got %d", ep.Total)
	}
	if ep, _ = s.Events(ctx, insight.EventFilter{Range: r, Source: "203.0.113.7", PageSize: 2, Page: 2}); ep.Total != 3 || len(ep.Rows) != 1 {
		t.Fatalf("paging: %+v", ep)
	}
	ed, ok, err := s.Event(ctx, "e3")
	if err != nil || !ok || ed.Exchange == nil || ed.Exchange.RespBytes != 8000 || ed.Exchange.EstTokens != 2000 {
		t.Fatalf("event detail: %+v ok=%v err=%v", ed, ok, err)
	}
	if ed.Exchange.RespPreview != "<html>contact</html>" || ed.Exchange.Outcome != tracer.ModelOK || ed.Exchange.PromptTokens != 210 || ed.Exchange.CompletionTokens != 96 {
		t.Fatalf("chain fields not persisted: %+v", ed.Exchange)
	}
	if d, _, _ := s.SourceDetail(ctx, "203.0.113.7", r, 1, 10); len(d.Steps) == 0 || d.Steps[len(d.Steps)-1].LLMOutcome != tracer.ModelOK {
		t.Fatalf("step must carry the model outcome: %+v", d.Steps)
	}
	if !strings.Contains(string(ed.Raw), `"ID": "e3"`) {
		t.Fatalf("raw: %s", ed.Raw)
	}
	if _, ok, _ := s.Event(ctx, "nope"); ok {
		t.Fatal("unknown event found")
	}

	sf, err := s.Surfaces(ctx, r)
	if err != nil || len(sf) != 1 || sf[0].Surface != "WordPress" || sf[0].Cost.HeldSeconds != 10 || sf[0].Sources != 2 {
		t.Fatalf("surfaces: %+v %v", sf, err)
	}
	ips, err := s.HitIPs(ctx, r, "")
	if err != nil || len(ips) != 2 {
		t.Fatalf("hit ips: %v %v", ips, err)
	}
	if ips, _ = s.HitIPs(ctx, r, "ai_agent"); len(ips) != 1 || ips[0] != "203.0.113.7" {
		t.Fatalf("hit ips by class: %v", ips)
	}
}

func TestMigrateIdempotent(t *testing.T) {
	s := testStore(t)
	for i := 0; i < 2; i++ {
		if err := s.migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNotReadyIsReported(t *testing.T) {
	s, err := Open(Config{DSN: "postgres://nobody@127.0.0.1:1/none?sslmode=disable&connect_timeout=1"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Overview(context.Background(), insight.ParseRange("24h", time.Now())); err != ErrNotReady {
		t.Fatalf("err=%v", err)
	}
	// Queueing while down must not block.
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			s.AddEvent(tracer.Event{ID: fmt.Sprint(i)})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("AddEvent blocked")
	}
}

func TestInvalidDSN(t *testing.T) {
	if _, err := Open(Config{DSN: "://bad"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestCleanSanitises(t *testing.T) {
	if got := clean("a\x00b\xffc"); !utf8.ValidString(got) || strings.Contains(got, "\x00") {
		t.Fatalf("not sanitised: %q", got)
	}
}

func TestBackfillFromLog(t *testing.T) {
	s := testStore(t)
	dir := t.TempDir()
	now := time.Now().UTC()
	e := ev("b1", "203.0.113.50", now.Add(-time.Minute), "recon", "unknown", 3)
	x := tracer.Exchange{EventID: "b1", Time: now.Format(time.RFC3339), Protocol: "HTTP", Source: "203.0.113.50",
		Surface: "WordPress", ReqBytes: 10, RespBytes: 400, RespStatus: 200, HeldMs: 1000}
	evj, _ := json.Marshal(map[string]any{"event": e, "level": "info", "msg": "New Event"})
	exj, _ := json.Marshal(map[string]any{"exchange": x, "level": "info", "msg": "New Exchange"})
	body := string(evj) + "\n{garbage\n" + string(exj) + "\n"
	if err := os.WriteFile(dir+"/edgeview.log", []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := s.Backfill(context.Background(), dir+"/edgeview.log", 3); n != 1 {
		t.Fatalf("backfilled %d", n)
	}
	r := insight.ParseRange("24h", time.Now())
	waitFor(t, "backfill rows", func() bool {
		o, err := s.Overview(context.Background(), r)
		return err == nil && o.Events == 1 && o.Cost.Exchanges == 1
	})
	// A second run is idempotent: nothing is duplicated.
	s.Backfill(context.Background(), dir+"/edgeview.log", 3)
	time.Sleep(300 * time.Millisecond)
	if o, _ := s.Overview(context.Background(), r); o.Events != 1 || o.Cost.Exchanges != 1 {
		t.Fatalf("second backfill duplicated rows: %+v", o)
	}
	// A redeploy imports history the database does not have yet, even when it
	// is older than the newest stored event.
	old := ev("b-old", "203.0.113.51", now.Add(-5*time.Hour), "recon", "unknown", 1)
	old.RequestURI = "/.env"
	old.Handler = "ProbeFiles"
	old.AlertReason = "敏感路径: /.env"
	old.Level = "alert"
	oj, _ := json.Marshal(map[string]any{"event": old, "level": "info", "msg": "New Event"})
	if err := os.WriteFile(dir+"/edgeview.log", []byte(string(oj)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := s.Backfill(context.Background(), dir+"/edgeview.log", 3); n != 1 {
		t.Fatalf("missing historical event was not imported, queued %d", n)
	}
	waitFor(t, "historical import", func() bool {
		o, err := s.Overview(context.Background(), insight.ParseRange("24h", time.Now()))
		return err == nil && o.Events == 2
	})
	d, ok, err := s.Event(context.Background(), "b-old")
	if err != nil || !ok || d.OwaspID != "A05:2021" {
		t.Fatalf("imported event owasp: ok=%v err=%v %+v", ok, err, d.EventRow)
	}
}

func TestBackfillFillsMissingHeldMs(t *testing.T) {
	s := testStore(t)
	dir := t.TempDir()
	now := time.Now().UTC()
	e := ev("h1", "203.0.113.60", now.Add(-time.Minute), "recon", "unknown", 3)
	x := tracer.Exchange{EventID: "h1", Time: now.Format(time.RFC3339), Protocol: "HTTP", Source: "203.0.113.60",
		Surface: "WordPress", ReqBytes: 10, RespBytes: 400, RespStatus: 200, HeldMs: 0}
	s.AddExchange(x)
	waitFor(t, "zero held row", func() bool {
		o, err := s.Overview(context.Background(), insight.ParseRange("24h", time.Now()))
		return err == nil && o.Cost.Exchanges == 1 && o.Cost.HeldMs == 0
	})
	x.HeldMs = 640
	evj, _ := json.Marshal(map[string]any{"event": e, "level": "info", "msg": "New Event"})
	exj, _ := json.Marshal(map[string]any{"exchange": x, "level": "info", "msg": "New Exchange"})
	if err := os.WriteFile(dir+"/edgeview.log", []byte(string(evj)+"\n"+string(exj)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.Backfill(context.Background(), dir+"/edgeview.log", 3)
	waitFor(t, "held ms filled", func() bool {
		o, err := s.Overview(context.Background(), insight.ParseRange("24h", time.Now()))
		return err == nil && o.Cost.HeldMs == 640
	})
}

func TestBackfillImportsIPRegistry(t *testing.T) {
	s := testStore(t)
	dir := t.TempDir()
	now := time.Now().UTC()

	// Seed one live classified alert source that already exists in events.
	live := ev("live-1", "203.0.113.70", now.Add(-2*time.Hour), "engaged", "ai_agent", 80)
	live.AlertReason = "敏感路径: /.env"
	s.AddEvent(live)
	waitFor(t, "live event stored", func() bool {
		o, err := s.Overview(context.Background(), insight.ParseRange("7d", time.Now()))
		return err == nil && o.Sources == 1
	})

	// edgeview-ips.json has both the live IP (with an earlier first_seen) and
	// a rotated-out historical IP that has no remaining raw log file.
	regJSON := map[string]any{
		"version": 1,
		"ips": []map[string]any{
			{
				"ip":         "203.0.113.70",
				"first_seen": now.Add(-48 * time.Hour).Format(time.RFC3339),
				"last_seen":  now.Add(-2 * time.Hour).Format(time.RFC3339),
				"hits":       9,
			},
			{
				"ip":         "203.0.113.71",
				"first_seen": now.Add(-72 * time.Hour).Format(time.RFC3339),
				"last_seen":  now.Add(-12 * time.Hour).Format(time.RFC3339),
				"hits":       14,
			},
		},
	}
	raw, _ := json.Marshal(regJSON)
	if err := os.WriteFile(dir+"/edgeview-ips.json", raw, 0o600); err != nil {
		t.Fatal(err)
	}

	if n := s.Backfill(context.Background(), dir+"/edgeview.log", 3); n != 1 {
		t.Fatalf("expected 1 imported registry IP, got %d", n)
	}
	// Second run is strictly idempotent.
	if n := s.Backfill(context.Background(), dir+"/edgeview.log", 3); n != 0 {
		t.Fatalf("expected 0 on second run, got %d", n)
	}

	r := insight.ParseRange("7d", time.Now())
	o, err := s.Overview(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if o.Sources != 2 {
		t.Fatalf("expected 2 unique alert sources, got %d", o.Sources)
	}
	if o.ByClass["ai_agent"] != 1 || o.ByClass["unknown"] != 1 {
		t.Fatalf("existing classification should be preserved: %+v", o.ByClass)
	}
	for _, f := range o.Features {
		if f.Name == "历史命中登记簿" {
			t.Fatalf("registry placeholder should not pollute overview features: %+v", o.Features)
		}
	}
	pg, err := s.Sources(context.Background(), insight.SourceFilter{Range: r, IP: "203.0.113.71"})
	if err != nil || len(pg.Rows) != 1 {
		t.Fatalf("expected imported historical source row: err=%v rows=%+v", err, pg.Rows)
	}
	if !pg.Rows[0].FirstSeen.Before(pg.Rows[0].LastSeen) {
		t.Fatalf("expected preserved first_seen < last_seen, got %v .. %v", pg.Rows[0].FirstSeen, pg.Rows[0].LastSeen)
	}
	if len(pg.Rows[0].Protocols) != 0 {
		t.Fatalf("expected empty protocols slice for archive-only source, got %+v", pg.Rows[0].Protocols)
	}
}

func TestSourceClassNeverDowngradesAfterIdleSession(t *testing.T) {
	s := testStore(t)
	now := time.Now().UTC()
	ip := "203.0.113.88"

	// First session classifies the source as an AI agent.
	a := ev("ag-1", ip, now.Add(-8*time.Hour), "post_exploitation", "ai_agent", 90)
	a.Metadata["agent_signals"] = "discovery_docs,mcp_connect"
	s.AddEvent(a)
	waitFor(t, "ai_agent stored", func() bool {
		o, err := s.Overview(context.Background(), insight.ParseRange("24h", time.Now()))
		return err == nil && o.ByClass["ai_agent"] == 1
	})

	// Hours later, after the 6h profiler TTL expires, a plain probe arrives as unknown / score 0.
	b := ev("ag-2", ip, now.Add(-time.Minute), "recon", "unknown", 0)
	b.Metadata["agent_signals"] = ""
	s.AddEvent(b)
	waitFor(t, "second event stored", func() bool {
		o, err := s.Overview(context.Background(), insight.ParseRange("24h", time.Now()))
		return err == nil && o.Events == 2
	})

	pg, err := s.Sources(context.Background(), insight.SourceFilter{Range: insight.ParseRange("24h", time.Now()), IP: ip})
	if err != nil || len(pg.Rows) != 1 {
		t.Fatalf("sources lookup: err=%v rows=%+v", err, pg.Rows)
	}
	if pg.Rows[0].Class != "ai_agent" || pg.Rows[0].AgentScore != 90 {
		t.Fatalf("source class/score was downgraded after idle session: %+v", pg.Rows[0])
	}
	if len(pg.Rows[0].Signals) != 2 {
		t.Fatalf("source signals were wiped after idle session: %+v", pg.Rows[0].Signals)
	}
}

func TestStoreAgentType(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	first := ev("t1", "203.0.113.80", now.Add(-2*time.Minute), "recon", "ai_agent", 60)
	first.UserAgent = "python-httpx/0.27"
	second := ev("t2", "203.0.113.80", now.Add(-time.Minute), "recon", "ai_agent", 80)
	second.UserAgent = "python-httpx/0.27"
	second.Metadata["agent_type"] = "HexStrike"
	later := ev("t3", "203.0.113.80", now, "recon", "unknown", 0)
	later.UserAgent = "curl/8"
	legacy := ev("t4", "203.0.113.81", now.Add(-time.Minute), "recon", "unknown", 0)
	legacy.UserAgent = "NyxStrike/1.0"
	s.AddEvent(first)
	s.AddEvent(second)
	s.AddEvent(later)
	s.AddEvent(legacy)

	r := insight.ParseRange("24h", time.Now())
	waitFor(t, "events", func() bool {
		o, err := s.Overview(ctx, r)
		return err == nil && o.Events == 4
	})
	pg, err := s.Sources(ctx, insight.SourceFilter{Range: r, Q: "hexstrike"})
	if err != nil || len(pg.Rows) != 1 || pg.Rows[0].AgentType != "HexStrike" {
		t.Fatalf("sources: %v %+v", err, pg.Rows)
	}
	evs, err := s.Events(ctx, insight.EventFilter{Range: r, Source: "203.0.113.80"})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs.Rows {
		want := "HexStrike"
		if e.ID == "t3" {
			want = ""
		}
		if e.AgentType != want {
			t.Fatalf("event %s agent type %q", e.ID, e.AgentType)
		}
	}
	if d, _, err := s.Event(ctx, "t1"); err != nil || d.AgentType != "HexStrike" {
		t.Fatalf("event detail: %v %q", err, d.AgentType)
	}

	s.relabelOWASP(ctx)
	d, ok, err := s.SourceDetail(ctx, "203.0.113.81", r, 1, 10)
	if err != nil || !ok || d.AgentType != "NyxStrike" || d.Class != "ai_agent" {
		t.Fatalf("relabelled source: %v %+v", err, d.SourceRow)
	}
	o, _ := s.Overview(ctx, r)
	for _, h := range o.Held {
		if h.AgentType == "" {
			t.Fatalf("held row without agent type: %+v", h)
		}
	}
}
