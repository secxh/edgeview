package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/jackc/pgx/v5"
	log "github.com/sirupsen/logrus"
)

// clean makes attacker-controlled text safe for a PostgreSQL text column: NUL
// bytes and invalid UTF-8 are rejected by the server.
func clean(s string) string {
	if s == "" {
		return s
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "\uFFFD")
	}
	return s
}

// ipArg returns a value for an inet column: the address text, or nil.
func ipArg(s string) any {
	if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
		return a.Unmap().String()
	}
	return nil
}

func eventSource(e tracer.Event) string {
	if e.SourceIp != "" {
		return e.SourceIp
	}
	h := e.RemoteAddr
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], "]") && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	return strings.Trim(h, "[]")
}

func parseTime(s string) time.Time {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	return time.Now().UTC()
}

func (s *Store) writeLoop(ctx context.Context) {
	defer s.wg.Done()
	batch := make([]item, 0, s.cfg.BatchSize)
	t := time.NewTicker(s.cfg.FlushInterval)
	defer t.Stop()

	flush := func(final bool) {
		if len(batch) == 0 {
			return
		}
		s.flushWithRetry(ctx, batch, final)
		batch = batch[:0]
	}
	for {
		select {
		case it := <-s.queue:
			batch = append(batch, it)
			mQueueDepth.Set(float64(len(s.queue)))
			if len(batch) >= s.cfg.BatchSize {
				flush(false)
			}
		case <-t.C:
			mQueueDepth.Set(float64(len(s.queue)))
			flush(false)
		case <-ctx.Done():
			// Drain what is already queued, then stop.
			for {
				select {
				case it := <-s.queue:
					batch = append(batch, it)
					if len(batch) >= s.cfg.BatchSize {
						flush(true)
					}
				default:
					flush(true)
					return
				}
			}
		}
	}
}

// flushWithRetry writes one batch. It waits for the database to become ready
// and retries with backoff; a batch that keeps failing is dropped and counted
// so the queue cannot jam forever behind a poison row.
func (s *Store) flushWithRetry(ctx context.Context, batch []item, final bool) {
	backoff := time.Second
	attempts := 0
	for {
		if !s.Ready() {
			if final {
				mDropped.Add(float64(len(batch)))
				return
			}
			select {
			case <-ctx.Done():
				mDropped.Add(float64(len(batch)))
				return
			case <-time.After(time.Second):
			}
			// Do not wait forever: queue pressure is handled by enqueue drops.
			continue
		}
		wctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		start := time.Now()
		err := s.writeBatch(wctx, batch)
		cancel()
		if err == nil {
			mFlushDuration.Observe(time.Since(start).Seconds())
			return
		}
		mErrors.Inc()
		attempts++
		log.Warnf("PostgreSQL batch write failed (attempt %d): %s", attempts, err.Error())
		if attempts >= 5 || final {
			mDropped.Add(float64(len(batch)))
			return
		}
		select {
		case <-ctx.Done():
			// Shutting down: one last try handled by loop, but do not spin.
			final = true
		case <-time.After(backoff):
		}
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
}

const insertEvent = `INSERT INTO events
 (id, ts, protocol, source_ip, source_port, surface, method, uri, host, user_agent, status, msg, level,
  alert_reason, lure, session_stage, agent_score, agent_class, owasp_id, owasp_name, attack_type, raw)
 VALUES ($1,$2,$3,$4::inet,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22::jsonb)
 ON CONFLICT (id) DO UPDATE SET
   agent_score = GREATEST(events.agent_score, EXCLUDED.agent_score),
   agent_class = CASE
                   WHEN (CASE EXCLUDED.agent_class WHEN 'ai_agent' THEN 3 WHEN 'likely_ai_agent' THEN 2 WHEN 'scanner' THEN 1 ELSE 0 END)
                      > (CASE events.agent_class  WHEN 'ai_agent' THEN 3 WHEN 'likely_ai_agent' THEN 2 WHEN 'scanner' THEN 1 ELSE 0 END)
                   THEN EXCLUDED.agent_class
                   ELSE events.agent_class
                 END,
   level       = CASE WHEN EXCLUDED.level = 'alert' THEN 'alert' ELSE events.level END
 WHERE EXCLUDED.agent_score > events.agent_score
    OR (CASE EXCLUDED.agent_class WHEN 'ai_agent' THEN 3 WHEN 'likely_ai_agent' THEN 2 WHEN 'scanner' THEN 1 ELSE 0 END)
     > (CASE events.agent_class  WHEN 'ai_agent' THEN 3 WHEN 'likely_ai_agent' THEN 2 WHEN 'scanner' THEN 1 ELSE 0 END)`

const insertExchange = `INSERT INTO exchanges
 (event_id, ts, protocol, source_ip, surface, lure, req_bytes, resp_bytes, resp_status, held_ms,
  resp_preview, resp_truncated, llm_outcome, llm_provider, llm_model, llm_prompt_tokens, llm_completion_tokens, llm_ms, llm_calls)
 VALUES ($1,$2,$3,$4::inet,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
 ON CONFLICT (event_id) DO UPDATE SET
   held_ms = EXCLUDED.held_ms
 WHERE exchanges.held_ms = 0 AND EXCLUDED.held_ms > exchanges.held_ms`

const upsertSource = `INSERT INTO sources
 (ip, first_seen, last_seen, class, stage, stage_rank, agent_score, signals, user_agent, agent_type)
 VALUES ($1::inet,$2,$3,$4,$5,$6,$7,$8,$9,$10)
 ON CONFLICT (ip) DO UPDATE SET
   first_seen  = LEAST(sources.first_seen, EXCLUDED.first_seen),
   last_seen   = GREATEST(sources.last_seen, EXCLUDED.last_seen),
   stage_rank  = GREATEST(sources.stage_rank, EXCLUDED.stage_rank),
   stage       = CASE WHEN EXCLUDED.stage_rank >= sources.stage_rank THEN EXCLUDED.stage ELSE sources.stage END,
   class       = CASE
                   WHEN (CASE EXCLUDED.class WHEN 'ai_agent' THEN 3 WHEN 'likely_ai_agent' THEN 2 WHEN 'scanner' THEN 1 ELSE 0 END)
                      > (CASE sources.class  WHEN 'ai_agent' THEN 3 WHEN 'likely_ai_agent' THEN 2 WHEN 'scanner' THEN 1 ELSE 0 END)
                   THEN EXCLUDED.class
                   WHEN (CASE EXCLUDED.class WHEN 'ai_agent' THEN 3 WHEN 'likely_ai_agent' THEN 2 WHEN 'scanner' THEN 1 ELSE 0 END)
                      = (CASE sources.class  WHEN 'ai_agent' THEN 3 WHEN 'likely_ai_agent' THEN 2 WHEN 'scanner' THEN 1 ELSE 0 END)
                    AND EXCLUDED.last_seen >= sources.last_seen
                   THEN EXCLUDED.class
                   ELSE sources.class
                 END,
   agent_score = GREATEST(sources.agent_score, EXCLUDED.agent_score),
   signals     = ARRAY(SELECT DISTINCT x FROM unnest(sources.signals || EXCLUDED.signals) AS t(x) WHERE x <> '' ORDER BY 1),
   user_agent  = CASE WHEN EXCLUDED.user_agent <> '' AND EXCLUDED.last_seen >= sources.last_seen THEN EXCLUDED.user_agent ELSE sources.user_agent END,
   agent_type  = CASE WHEN EXCLUDED.agent_type <> '' AND (sources.agent_type = '' OR EXCLUDED.last_seen >= sources.last_seen)
                      THEN EXCLUDED.agent_type ELSE sources.agent_type END`

type sourceAgg struct {
	ip        any
	first     time.Time
	last      time.Time
	class     string
	stage     string
	rank      int
	score     int
	signals   []string
	userAgent string
	agentType string
}

func (s *Store) writeBatch(ctx context.Context, items []item) error {
	b := &pgx.Batch{}
	nEv, nEx := 0, 0
	srcs := map[string]*sourceAgg{}

	for _, it := range items {
		switch {
		case it.ev != nil:
			e := *it.ev
			tracer.EnsureOWASP(&e)
			raw, err := json.Marshal(e)
			if err != nil {
				continue
			}
			// jsonb cannot hold \u0000.
			raw = bytes.ReplaceAll(raw, []byte(`\u0000`), []byte(`\ufffd`))
			ts := parseTime(e.DateTime)
			id := e.ID
			if id == "" {
				sum := sha256.Sum256(raw)
				id = "h-" + hex.EncodeToString(sum[:12])
			}
			src := eventSource(e)
			port, _ := strconv.Atoi(e.SourcePort)
			score, _ := strconv.Atoi(e.Metadata["agent_score"])
			stage := e.Metadata["session_stage"]
			class := e.Metadata["agent_class"]
			level := e.Level
			if tracer.IsAlertEvent(e) {
				level = "alert"
			}
			b.Queue(insertEvent, clean(id), ts, clean(e.Protocol), ipArg(src), nullInt(port),
				clean(e.Description), clean(e.HTTPMethod), clean(e.RequestURI), clean(e.HostHTTPRequest),
				clean(e.UserAgent), clean(e.Status), clean(e.Msg), clean(level), clean(e.AlertReason),
				clean(e.Handler), clean(stage), score, clean(class),
				clean(e.OwaspID), clean(e.OwaspName), clean(e.AttackType), raw)
			nEv++

			if ip := ipArg(src); ip != nil && class != "" {
				key := ip.(string)
				agg, ok := srcs[key]
				if !ok {
					agg = &sourceAgg{ip: ip, first: ts, last: ts}
					srcs[key] = agg
				}
				if ts.Before(agg.first) {
					agg.first = ts
				}
				if !ts.Before(agg.last) {
					agg.last = ts
					if e.UserAgent != "" {
						agg.userAgent = clean(e.UserAgent)
					}
				}
				if agg.class == "" || tracer.ClassRank(class) > tracer.ClassRank(agg.class) ||
					(tracer.ClassRank(class) == tracer.ClassRank(agg.class) && !ts.Before(agg.last)) {
					agg.class = class
				}
				if score > agg.score {
					agg.score = score
				}
				agg.signals = mergeSignals(agg.signals, splitSignals(e.Metadata["agent_signals"]))
				if t := e.Metadata["agent_type"]; t != "" && (agg.agentType == "" || !ts.Before(agg.last)) {
					agg.agentType = clean(t)
				}
				if r := tracer.StageRank(stage); r >= agg.rank {
					agg.rank = r
					agg.stage = stage
				}
			}
		case it.ex != nil:
			x := *it.ex
			b.Queue(insertExchange, clean(x.EventID), parseTime(x.Time), clean(x.Protocol), ipArg(x.Source),
				clean(x.Surface), clean(x.Lure), x.ReqBytes, x.RespBytes, x.RespStatus, x.HeldMs,
				clean(x.RespPreview), x.RespTruncated, clean(x.Model.Outcome), clean(x.Model.Provider), clean(x.Model.Model),
				x.Model.PromptTokens, x.Model.CompletionTokens, x.Model.Ms, x.Model.Calls)
			nEx++
		}
	}
	nSrc := 0
	for _, a := range srcs {
		if a.stage == "" {
			a.stage = tracer.StageName(0)
		}
		b.Queue(upsertSource, a.ip, a.first, a.last, a.class, a.stage, a.rank, a.score, nonNil(a.signals), a.userAgent, a.agentType)
		nSrc++
	}
	if b.Len() == 0 {
		return nil
	}
	if err := drain(s.pool.SendBatch(ctx, b), b.Len()); err != nil {
		return err
	}
	mWritten.WithLabelValues("event").Add(float64(nEv))
	mWritten.WithLabelValues("exchange").Add(float64(nEx))
	mWritten.WithLabelValues("source").Add(float64(nSrc))
	return nil
}

func nullInt(n int) any {
	if n <= 0 {
		return nil
	}
	return n
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func splitSignals(s string) []string {
	if s == "" {
		return []string{}
	}
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, clean(p))
		}
	}
	return out
}

func mergeSignals(existing, incoming []string) []string {
	if len(incoming) == 0 {
		return existing
	}
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))
	for _, s := range existing {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range incoming {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}
