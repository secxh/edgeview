package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/jackc/pgx/v5"
	log "github.com/sirupsen/logrus"
)

const upsertSourceFromRegistry = `INSERT INTO sources
 (ip, first_seen, last_seen, class, stage, stage_rank, agent_score, signals, user_agent)
 VALUES ($1::inet,$2,$3,'unknown','recon',0,0,'{}','')
 ON CONFLICT (ip) DO UPDATE SET
   first_seen = LEAST(sources.first_seen, EXCLUDED.first_seen),
   last_seen  = GREATEST(sources.last_seen, EXCLUDED.last_seen)`

// Backfill imports every retained JSON event log under the log directory
// (rotated backups, .gz archives, and historical logs under subdirectories)
// as well as persisted hit-IP registries (edgeview-ips.json) into the database
// so history recorded before PostgreSQL was enabled, or before log rotation
// evicted older files, is not lost. Inserts are idempotent, so a redeploy fills
// whatever the database is still missing. It waits for the database, runs in
// the caller's goroutine and returns the number of events queued/imported.
func (s *Store) Backfill(ctx context.Context, logPath string, _ int) int {
	if logPath == "" {
		return 0
	}
	for !s.Ready() {
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(time.Second):
		}
	}
	// Re-read every retained log file on start. Inserts are idempotent, so a
	// redeploy imports whatever the database is still missing, including
	// history older than the newest row already stored.
	files := tracer.AllLogFiles(logPath)
	replayer := tracer.NewSessionReplayer()
	seenAlertIPs := map[string]struct{}{}
	queued := 0
	exchanges := 0
	for _, name := range files {
		if ctx.Err() != nil {
			break
		}
		_, err := tracer.ReplayLogFile(name,
			func(e tracer.Event) {
				e = replayer.Observe(e)
				tracer.EnsureOWASP(&e)
				if tracer.IsAlertEvent(e) {
					if ip := ipArg(eventSource(e)); ip != nil {
						seenAlertIPs[ip.(string)] = struct{}{}
					}
				}
				if s.enqueueBlocking(ctx, item{ev: &e}) {
					queued++
				}
				if x, ok := tracer.ExchangeFromEvent(e); ok {
					if s.enqueueBlocking(ctx, item{ex: &x}) {
						exchanges++
					}
				}
			},
			func(x tracer.Exchange) {
				if s.enqueueBlocking(ctx, item{ex: &x}) {
					exchanges++
				}
			})
		if err != nil && ctx.Err() == nil && !isNotExist(err) {
			log.Warnf("Backfill of %s stopped: %s", name, err.Error())
		}
	}
	if queued > 0 || exchanges > 0 {
		log.Infof("Backfilled %d events and %d exchanges from %d log files into PostgreSQL", queued, exchanges, len(files))
	} else {
		log.Infof("Backfill found no events in %s (%d files checked)", logPath, len(files))
	}
	ipImported := s.backfillIPRegistries(ctx, logPath, seenAlertIPs)
	s.relabelOWASP(ctx)
	return queued + ipImported
}

// backfillIPRegistries imports historical hit IPs persisted in edgeview-ips.json
// (and any archived copies under logs/history/) whose raw log lines were
// already rotated off disk before PostgreSQL was enabled. IPs that already have
// an alert event in PostgreSQL only widen their first_seen/last_seen span in
// sources without adding a synthetic event.
func (s *Store) backfillIPRegistries(ctx context.Context, logPath string, seenAlertIPs map[string]struct{}) int {
	records, nFiles := tracer.LoadIPRegistries(logPath)
	if len(records) == 0 || ctx.Err() != nil {
		return 0
	}
	if seenAlertIPs == nil {
		seenAlertIPs = map[string]struct{}{}
	}
	rows, err := s.pool.Query(ctx, `SELECT host(source_ip) FROM events WHERE level = 'alert' AND source_ip IS NOT NULL GROUP BY source_ip`)
	if err == nil {
		for rows.Next() {
			var ip string
			if rows.Scan(&ip) == nil && ip != "" {
				seenAlertIPs[ip] = struct{}{}
			}
		}
		rows.Close()
	}

	const maxBatch = 500
	batch := &pgx.Batch{}
	imported := 0
	flush := func() bool {
		if batch.Len() == 0 {
			return true
		}
		wctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := drain(s.pool.SendBatch(wctx, batch), batch.Len())
		cancel()
		batch = &pgx.Batch{}
		if err != nil {
			log.Warnf("Backfill of IP registry batch failed: %s", err.Error())
			return false
		}
		return true
	}

	for _, rec := range records {
		if ctx.Err() != nil {
			break
		}
		ip := ipArg(rec.IP)
		if ip == nil {
			continue
		}
		norm := ip.(string)
		first, _ := time.Parse(time.RFC3339, rec.FirstSeen)
		last, _ := time.Parse(time.RFC3339, rec.LastSeen)
		if last.IsZero() {
			last = first
		}
		if first.IsZero() {
			first = last
		}
		if last.IsZero() {
			continue
		}
		if first.After(last) {
			first = last
		}

		batch.Queue(upsertSourceFromRegistry, norm, first, last)
		if _, exists := seenAlertIPs[norm]; !exists {
			hits := rec.Hits
			if hits <= 0 {
				hits = 1
			}
			id := "ipreg-" + norm
			reason := fmt.Sprintf("历史命中登记簿（原始日志已轮转，累计命中 %d 次）", hits)
			ev := tracer.Event{
				ID:          id,
				DateTime:    last.UTC().Format(time.RFC3339),
				SourceIp:    norm,
				Level:       "alert",
				Handler:     "历史命中登记簿",
				AlertReason: reason,
				Msg:         fmt.Sprintf("历史命中记录导入（原始日志已轮转，累计命中 %d 次，首次 %s）", hits, first.UTC().Format("2006-01-02 15:04:05 UTC")),
				Metadata: map[string]string{
					"imported_from":     "edgeview-ips.json",
					"ip_registry_hits":  strconv.Itoa(hits),
					"ip_registry_first": first.UTC().Format(time.RFC3339),
					"ip_registry_last":  last.UTC().Format(time.RFC3339),
					"session_stage":     "recon",
					"agent_class":       "unknown",
				},
			}
			raw, err := json.Marshal(ev)
			if err == nil {
				raw = bytes.ReplaceAll(raw, []byte(`\u0000`), []byte(`\ufffd`))
				batch.Queue(insertEvent, id, last, "", norm, nil,
					"", "", "", "", "", "", clean(ev.Msg), "alert", clean(reason),
					clean(ev.Handler), "recon", 0, "unknown",
					"", "", "", raw)
				seenAlertIPs[norm] = struct{}{}
				imported++
			}
		}
		if batch.Len() >= maxBatch {
			if !flush() {
				break
			}
		}
	}
	flush()

	if imported > 0 {
		log.Infof("Backfilled %d historical alert IPs from %d IP registry files into PostgreSQL (%d total in registry)", imported, nFiles, len(records))
	}
	return imported
}

// relabelOWASP recomputes the attempt class from the stored event in bounded
// pages so large historical imports keep memory usage low.
func (s *Store) relabelOWASP(ctx context.Context) {
	const pageSize = 1000
	lastID := ""
	found := map[string]agentFinding{}
	defer s.labelAgentTypes(ctx, found)
	type pending struct {
		id, owaspID, owaspName, attackType string
		raw                                []byte
	}
	for {
		if ctx.Err() != nil {
			return
		}
		rows, err := s.pool.Query(ctx,
			`SELECT id, raw, owasp_id, owasp_name, attack_type FROM events WHERE id > $1 ORDER BY id LIMIT $2`,
			lastID, pageSize)
		if err != nil {
			return
		}
		var page []pending
		for rows.Next() {
			var p pending
			if err := rows.Scan(&p.id, &p.raw, &p.owaspID, &p.owaspName, &p.attackType); err != nil {
				rows.Close()
				return
			}
			page = append(page, p)
		}
		rows.Close()
		if len(page) == 0 {
			return
		}
		lastID = page[len(page)-1].id
		for _, p := range page {
			if strings.HasPrefix(p.id, "ipreg-") {
				continue
			}
			var e tracer.Event
			if err := json.Unmarshal(p.raw, &e); err != nil {
				continue
			}
			if t, strong := tracer.DetectAgentType(e); t != "" {
				if ip, ok := ipArg(eventSource(e)).(string); ok {
					if prev, seen := found[ip]; !seen || (strong && !prev.strong) {
						found[ip] = agentFinding{agent: t, strong: strong}
					}
				}
			}
			e.OwaspID, e.OwaspName, e.AttackType = "", "", ""
			tracer.EnsureOWASP(&e)
			if e.OwaspID == p.owaspID && e.OwaspName == p.owaspName && e.AttackType == p.attackType {
				continue
			}
			_, _ = s.pool.Exec(ctx, `UPDATE events SET owasp_id=$2, owasp_name=$3, attack_type=$4 WHERE id=$1`,
				p.id, e.OwaspID, e.OwaspName, e.AttackType)
		}
		if len(page) < pageSize {
			return
		}
	}
}

type agentFinding struct {
	agent  string
	strong bool
}

// labelAgentTypes records framework fingerprints found in stored events whose
// log lines may already have been rotated away.
func (s *Store) labelAgentTypes(ctx context.Context, found map[string]agentFinding) {
	if len(found) == 0 || ctx.Err() != nil {
		return
	}
	b := &pgx.Batch{}
	flush := func() {
		if b.Len() == 0 {
			return
		}
		if err := drain(s.pool.SendBatch(ctx, b), b.Len()); err != nil {
			log.Warnf("Labelling AI agent types failed: %s", err.Error())
		}
		b = &pgx.Batch{}
	}
	for ip, f := range found {
		sig, weight := tracer.AgentTypeWeight(f.strong)
		if f.strong {
			b.Queue(`UPDATE sources SET agent_type = $2, class = 'ai_agent',
				agent_score = GREATEST(agent_score, $3),
				signals = ARRAY(SELECT DISTINCT x FROM unnest(signals || ARRAY[$4::text]) AS t(x) WHERE x <> '' ORDER BY 1)
				WHERE ip = $1::inet AND agent_type = ''`, ip, f.agent, weight, sig)
			b.Queue(`UPDATE events SET agent_class = 'ai_agent', agent_score = GREATEST(agent_score, $2)
				WHERE source_ip = $1::inet AND agent_class <> 'ai_agent' AND id NOT LIKE 'ipreg-%'`, ip, weight)
		} else {
			b.Queue(`UPDATE sources SET agent_type = $2,
				agent_score = GREATEST(agent_score, $3),
				signals = ARRAY(SELECT DISTINCT x FROM unnest(signals || ARRAY[$4::text]) AS t(x) WHERE x <> '' ORDER BY 1)
				WHERE ip = $1::inet AND agent_type = '' AND class IN ('ai_agent', 'likely_ai_agent')`, ip, f.agent, weight, sig)
		}
		if b.Len() >= 200 {
			flush()
		}
	}
	flush()
}

func isNotExist(err error) bool { return errors.Is(err, os.ErrNotExist) }
