package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"

	"github.com/edgeview/edgeview/v3/internal/geo"
	"github.com/edgeview/edgeview/v3/internal/insight"
	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var _ insight.Repository = (*Store)(nil)

const alertCond = "level = 'alert'"

func (s *Store) check() error {
	if !s.Ready() {
		return ErrNotReady
	}
	return nil
}

// likeEscape neutralises LIKE wildcards in user search input.
func likeEscape(q string) string {
	q = strings.ReplaceAll(q, `\`, `\\`)
	q = strings.ReplaceAll(q, `%`, `\%`)
	return strings.ReplaceAll(q, `_`, `\_`)
}

func addCost(c *insight.Cost, exchanges int, heldMs, req, resp int64) {
	c.Exchanges = exchanges
	c.HeldMs = heldMs
	c.HeldSeconds = heldMs / 1000
	c.BytesSent = req      // bytes the attacker sent
	c.BytesReceived = resp // bytes the attacker received
	c.EstTokensRead = int64(tracer.EstimateTokens(int(resp)))
	c.EstTokensWrote = int64(tracer.EstimateTokens(int(req)))
}

// Overview implements insight.Repository.
func (s *Store) Overview(ctx context.Context, r insight.Range) (insight.Overview, error) {
	v, err := s.overview(ctx, r)
	return v, wrapErr(err)
}

func (s *Store) overview(ctx context.Context, r insight.Range) (insight.Overview, error) {
	var o insight.Overview
	if err := s.check(); err != nil {
		return o, err
	}
	o.Range = r
	o.ByClass = map[string]int{}
	o.ByStage = map[string]int{}
	step := insight.BucketFor(r)
	o.BucketSecs = int(step.Seconds())

	qctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg        sync.WaitGroup
		errOnce   sync.Once
		firstErr  error
		got       map[int64]insight.Bucket
		countries []insight.CountryCount
		byClass   = map[string]int{}
		byStage   = map[string]int{}
		features  []insight.NamedCount
		owasp     []insight.OwaspCount
		cost      insight.Cost
		heldRows  []insight.HeldRow
		eventsN   int
		alertsN   int
		sourcesN  int
		surfacesN int
	)
	fail := func(err error) {
		if err != nil {
			errOnce.Do(func() {
				firstErr = err
				cancel()
			})
		}
	}
	run := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fail(fn())
		}()
	}

	// 1. Top-level counts.
	run(func() error {
		return s.pool.QueryRow(qctx, `
			SELECT count(*), count(*) FILTER (WHERE `+alertCond+`),
			       count(DISTINCT source_ip) FILTER (WHERE `+alertCond+`),
			       count(DISTINCT surface) FILTER (WHERE surface <> '')
			FROM events WHERE ts >= $1 AND ts < $2`, r.From, r.To).
			Scan(&eventsN, &alertsN, &sourcesN, &surfacesN)
	})

	// 2. Merged distinct alert sources -> ByClass, ByStage, and Countries in ONE scan.
	run(func() error {
		rows, err := s.pool.Query(qctx, `
			SELECT host(a.source_ip), coalesce(s.class,'unknown'), coalesce(s.stage,'recon')
			FROM (SELECT DISTINCT source_ip FROM events
			      WHERE ts >= $1 AND ts < $2 AND `+alertCond+` AND source_ip IS NOT NULL) a
			LEFT JOIN sources s ON s.ip = a.source_ip`, r.From, r.To)
		if err != nil {
			return err
		}
		defer rows.Close()
		cc := map[string]*insight.CountryCount{}
		for rows.Next() {
			var ip, cls, st string
			if err := rows.Scan(&ip, &cls, &st); err != nil {
				return err
			}
			byClass[cls]++
			byStage[st]++
			c := geo.Lookup(ip)
			key := c.Code
			if key == "" {
				key = "??"
			}
			e, ok := cc[key]
			if !ok {
				name := c.Name
				if name == "" {
					name = "Unknown"
				}
				e = &insight.CountryCount{Code: c.Code, Name: name, Flag: c.Flag}
				cc[key] = e
			}
			e.Count++
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, c := range cc {
			countries = append(countries, *c)
		}
		sort.Slice(countries, func(i, j int) bool { return countries[i].Count > countries[j].Count })
		if len(countries) > 24 {
			countries = countries[:24]
		}
		return nil
	})

	// 3. Trend buckets.
	run(func() error {
		rows, err := s.pool.Query(qctx, `
			SELECT (floor(extract(epoch FROM ts) / $3) * $3)::bigint AS b,
			       count(*), count(*) FILTER (WHERE `+alertCond+`)
			FROM events WHERE ts >= $1 AND ts < $2 GROUP BY 1`, r.From, r.To, float64(o.BucketSecs))
		if err != nil {
			return err
		}
		defer rows.Close()
		m := map[int64]insight.Bucket{}
		for rows.Next() {
			var b int64
			var bk insight.Bucket
			if err := rows.Scan(&b, &bk.Events, &bk.Alerts); err != nil {
				return err
			}
			m[b] = bk
		}
		got = m
		return rows.Err()
	})

	// 4. Top alert features.
	run(func() error {
		rows, err := s.pool.Query(qctx, `
			SELECT regexp_replace(alert_reason, '[:(：（].*$', '') AS f, count(*) FROM events
			WHERE ts >= $1 AND ts < $2 AND `+alertCond+` AND alert_reason <> '' AND id NOT LIKE 'ipreg-%'
			GROUP BY 1 ORDER BY 2 DESC LIMIT 8`, r.From, r.To)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var nc insight.NamedCount
			if err := rows.Scan(&nc.Name, &nc.Count); err != nil {
				return err
			}
			features = append(features, nc)
		}
		return rows.Err()
	})

	// 5. OWASP breakdown.
	run(func() error {
		rows, err := s.pool.Query(qctx, `
			SELECT owasp_id, owasp_name, attack_type, count(*) FROM events
			WHERE ts >= $1 AND ts < $2 AND owasp_id <> ''
			GROUP BY 1, 2, 3`, r.From, r.To)
		if err != nil {
			return err
		}
		defer rows.Close()
		type owaspAgg struct {
			count insight.OwaspCount
			tech  map[string]int
		}
		byID := map[string]*owaspAgg{}
		for rows.Next() {
			var id, name, tech string
			var n int
			if err := rows.Scan(&id, &name, &tech, &n); err != nil {
				return err
			}
			agg := byID[id]
			if agg == nil {
				agg = &owaspAgg{count: insight.OwaspCount{ID: id, Name: name}, tech: map[string]int{}}
				byID[id] = agg
			}
			agg.count.Count += n
			agg.tech[tech] += n
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, agg := range byID {
			if len(agg.tech) == 1 {
				for tech := range agg.tech {
					agg.count.Technique = tech
				}
			} else if len(agg.tech) > 1 {
				agg.count.Technique = "多种尝试"
			}
			owasp = append(owasp, agg.count)
		}
		sort.Slice(owasp, func(i, j int) bool {
			if owasp[i].Count != owasp[j].Count {
				return owasp[i].Count > owasp[j].Count
			}
			return owasp[i].ID < owasp[j].ID
		})
		return nil
	})

	// 6. Exchange cost totals.
	run(func() error {
		var ex int
		var held, rq, rs int64
		if err := s.pool.QueryRow(qctx, `
			SELECT count(*), coalesce(sum(held_ms),0), coalesce(sum(req_bytes),0), coalesce(sum(resp_bytes),0)
			FROM exchanges WHERE ts >= $1 AND ts < $2`, r.From, r.To).Scan(&ex, &held, &rq, &rs); err != nil {
			return err
		}
		addCost(&cost, ex, held, rq, rs)
		return nil
	})

	// 7. Held rows (top 100 by held_ms + scoped behavior lookup).
	run(func() error {
		h, err := s.heldRows(qctx, r)
		if err != nil {
			return err
		}
		heldRows = h
		return nil
	})

	wg.Wait()
	if firstErr != nil {
		return o, firstErr
	}

	o.Events, o.Alerts, o.Sources, o.Surfaces = eventsN, alertsN, sourcesN, surfacesN
	o.ByClass = byClass
	o.ByStage = byStage
	o.Countries = countries
	o.Trend = insight.FillBuckets(r, step, got)
	o.Features = features
	o.Owasp = owasp
	o.Cost = cost
	o.Held = heldRows
	o.Normalize()
	return o, nil
}

func (s *Store) heldRows(ctx context.Context, r insight.Range) ([]insight.HeldRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT host(e.source_ip),
		       coalesce(sum(x.held_ms),0)::bigint,
		       (coalesce(sum(x.held_ms),0)::bigint / 1000),
		       count(*),
		       coalesce(max(s.class), 'unknown'),
		       coalesce(max(s.stage), 'recon'),
		       coalesce(max(s.agent_type), '')
		FROM events e
		LEFT JOIN exchanges x ON x.event_id = e.id
		LEFT JOIN sources s ON s.ip = e.source_ip
		WHERE e.ts >= $1 AND e.ts < $2 AND e.source_ip IS NOT NULL
		GROUP BY e.source_ip
		ORDER BY 2 DESC, 4 DESC, 1
		LIMIT 100`, r.From, r.To)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []insight.HeldRow
	ips := make([]string, 0, 100)
	for rows.Next() {
		var row insight.HeldRow
		if err := rows.Scan(&row.IP, &row.HeldMs, &row.HeldSeconds, &row.Requests, &row.Class, &row.Stage, &row.AgentType); err != nil {
			return nil, err
		}
		row.AgentType = tracer.VisibleAgentType(row.Class, row.AgentType)
		c := geo.Lookup(row.IP)
		row.Country, row.CountryCode, row.Flag = c.Name, c.Code, c.Flag
		out = append(out, row)
		ips = append(ips, row.IP)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return out, nil
	}
	beh, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (source_ip) host(source_ip), b
		FROM (
			SELECT source_ip,
			       coalesce(nullif(lure,''), nullif(alert_reason,''), split_part(uri,'?',1)) AS b,
			       count(*) AS n
			FROM events
			WHERE ts >= $1 AND ts < $2 AND source_ip = ANY($3::inet[])
			GROUP BY 1, 2
		) t
		WHERE b <> ''
		ORDER BY source_ip, n DESC, b`, r.From, r.To, ips)
	if err != nil {
		return nil, err
	}
	defer beh.Close()
	best := make(map[string]string, len(ips))
	for beh.Next() {
		var ip, name string
		if err := beh.Scan(&ip, &name); err != nil {
			return nil, err
		}
		best[ip] = name
	}
	for i := range out {
		out[i].Behavior = best[out[i].IP]
	}
	return out, beh.Err()
}

// Sources implements insight.Repository.
func (s *Store) Sources(ctx context.Context, f insight.SourceFilter) (insight.SourcePage, error) {
	v, err := s.sources(ctx, f)
	return v, wrapErr(err)
}

func (s *Store) sources(ctx context.Context, f insight.SourceFilter) (insight.SourcePage, error) {
	var page insight.SourcePage
	if err := s.check(); err != nil {
		return page, err
	}
	f.Page, f.PageSize = insight.ClampPage(f.Page, f.PageSize, 30, 100)
	page.Page, page.Size = f.Page, f.PageSize

	args := []any{f.Range.From, f.Range.To}
	where := ""
	ipCondA := ""
	ipCondX := ""
	if f.IP != "" {
		if ipArg(f.IP) == nil {
			page.Rows = []insight.SourceRow{}
			page.ByClass = map[string]int{}
			return page, nil
		}
		args = append(args, f.IP)
		n := len(args)
		ipCondA = fmt.Sprintf(" AND e.source_ip = $%d::inet", n)
		ipCondX = fmt.Sprintf(" AND source_ip = $%d::inet", n)
	} else if q := strings.TrimSpace(f.Q); q != "" {
		args = append(args, "%"+likeEscape(q)+"%")
		n := len(args)
		where = fmt.Sprintf(` WHERE (host(a.ip) ILIKE $%d OR s.user_agent ILIKE $%d OR array_to_string(s.signals, ',') ILIKE $%d OR s.agent_type ILIKE $%d)`, n, n, n, n)
	}
	base := `
	WITH a AS (
	  SELECT e.source_ip AS ip, min(e.ts) AS first_seen, max(e.ts) AS last_seen,
	         count(*) AS requests, count(*) FILTER (WHERE e.level = 'alert') AS alerts,
	         coalesce(array_agg(DISTINCT e.protocol) FILTER (WHERE e.protocol <> ''), '{}') AS protocols,
	         count(DISTINCT e.surface) FILTER (WHERE e.surface <> '') AS surfaces,
	         bool_and(e.id LIKE 'ipreg-%') AS only_ipreg
	  FROM events e
	  WHERE e.ts >= $1 AND e.ts < $2 AND e.level = 'alert' AND e.source_ip IS NOT NULL` + ipCondA + `
	  GROUP BY e.source_ip),
	x AS (
	  SELECT source_ip AS ip, count(*) AS n, sum(held_ms) AS held, sum(req_bytes) AS rq, sum(resp_bytes) AS rs
	  FROM exchanges WHERE ts >= $1 AND ts < $2 AND source_ip IS NOT NULL` + ipCondX + ` GROUP BY source_ip),
	j AS (
	  SELECT host(a.ip) AS ip,
	         CASE WHEN a.only_ipreg AND s.first_seen IS NOT NULL AND s.first_seen < a.first_seen THEN s.first_seen ELSE a.first_seen END AS first_seen,
	         a.last_seen, a.requests, a.alerts, a.protocols, a.surfaces,
	         coalesce(s.class,'unknown') AS class, coalesce(s.stage,'recon') AS stage,
	         coalesce(s.agent_score,0) AS score, coalesce(s.signals,'{}') AS signals, coalesce(s.user_agent,'') AS ua,
	         coalesce(x.n,0) AS xn, coalesce(x.held,0) AS held, coalesce(x.rq,0) AS rq, coalesce(x.rs,0) AS rs,
	         coalesce(s.agent_type,'') AS agent_type
	  FROM a LEFT JOIN sources s ON s.ip = a.ip LEFT JOIN x ON x.ip = a.ip` + where + `)`

	page.ByClass = map[string]int{}
	rowArgs := append([]any(nil), args...)
	cond := ""
	if f.Class != "" {
		rowArgs = append(rowArgs, f.Class)
		cond = fmt.Sprintf(" WHERE class = $%d", len(rowArgs))
	}
	order := "last_seen DESC"
	switch f.Sort {
	case "score":
		order = "score DESC, last_seen DESC"
	case "held":
		order = "held DESC, last_seen DESC"
	case "requests":
		order = "requests DESC, last_seen DESC"
	}
	rowArgs = append(rowArgs, f.PageSize, (f.Page-1)*f.PageSize)

	var (
		wg       sync.WaitGroup
		cErr     error
		rErr     error
		byClass  = map[string]int{}
		gotRows  []insight.SourceRow
		gotTotal int
	)

	if f.IP == "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			crows, err := s.pool.Query(ctx, base+` SELECT class, count(*) FROM j GROUP BY 1`, args...)
			if err != nil {
				cErr = err
				return
			}
			defer crows.Close()
			for crows.Next() {
				var c string
				var n int
				if err := crows.Scan(&c, &n); err != nil {
					cErr = err
					return
				}
				byClass[c] = n
			}
			cErr = crows.Err()
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		rows, err := s.pool.Query(ctx, base+` SELECT j.*, count(*) OVER() FROM j`+cond+
			fmt.Sprintf(" ORDER BY %s LIMIT $%d OFFSET $%d", order, len(rowArgs)-1, len(rowArgs)), rowArgs...)
		if err != nil {
			rErr = err
			return
		}
		defer rows.Close()
		for rows.Next() {
			var sr insight.SourceRow
			var xn int
			var held, rq, rs int64
			var total int
			if err := rows.Scan(&sr.IP, &sr.FirstSeen, &sr.LastSeen, &sr.Requests, &sr.Alerts, &sr.Protocols,
				&sr.Surfaces, &sr.Class, &sr.Stage, &sr.AgentScore, &sr.Signals, &sr.UserAgent,
				&xn, &held, &rq, &rs, &sr.AgentType, &total); err != nil {
				rErr = err
				return
			}
			sr.AgentType = tracer.VisibleAgentType(sr.Class, sr.AgentType)
			gotTotal = total
			addCost(&sr.Cost, xn, held, rq, rs)
			fillGeo(&sr)
			gotRows = append(gotRows, sr)
		}
		rErr = rows.Err()
	}()

	wg.Wait()
	if cErr != nil {
		return page, cErr
	}
	if rErr != nil {
		return page, rErr
	}
	page.Total = gotTotal
	page.Rows = gotRows
	if f.IP != "" {
		for _, sr := range page.Rows {
			byClass[sr.Class]++
		}
	}
	page.ByClass = byClass
	if page.Rows == nil {
		page.Rows = []insight.SourceRow{}
	}
	return page, s.fillSparks(ctx, page.Rows, f.Range)
}

func fillGeo(sr *insight.SourceRow) {
	c := geo.Lookup(sr.IP)
	sr.Country, sr.CountryCode, sr.Flag = c.Name, c.Code, c.Flag
}

const sparkPoints = 24

func (s *Store) fillSparks(ctx context.Context, rows []insight.SourceRow, r insight.Range) error {
	if len(rows) == 0 {
		return nil
	}
	ips := make([]string, len(rows))
	idx := map[string]int{}
	for i := range rows {
		ips[i] = rows[i].IP
		idx[rows[i].IP] = i
		rows[i].Spark = make([]int, sparkPoints)
	}
	span := r.To.Sub(r.From).Seconds()
	q, err := s.pool.Query(ctx, `
		SELECT host(source_ip), LEAST(floor((extract(epoch FROM ts) - $3) / $4)::int, $5 - 1), count(*)
		FROM events WHERE source_ip = ANY($1::inet[]) AND ts >= $2 AND ts < $6 AND level = 'alert'
		GROUP BY 1,2`, ips, r.From, float64(r.From.Unix()), span/sparkPoints, sparkPoints, r.To)
	if err != nil {
		return err
	}
	defer q.Close()
	for q.Next() {
		var ip string
		var b, n int
		if err := q.Scan(&ip, &b, &n); err != nil {
			return err
		}
		if i, ok := idx[ip]; ok && b >= 0 && b < sparkPoints {
			rows[i].Spark[b] = n
		}
	}
	return q.Err()
}

// SourceDetail implements insight.Repository.
func (s *Store) SourceDetail(ctx context.Context, ip string, r insight.Range, page, size int) (insight.SourceDetail, bool, error) {
	v, ok, err := s.sourceDetail(ctx, ip, r, page, size)
	return v, ok, wrapErr(err)
}

func (s *Store) sourceDetail(ctx context.Context, ip string, r insight.Range, page, size int) (insight.SourceDetail, bool, error) {
	var d insight.SourceDetail
	if err := s.check(); err != nil {
		return d, false, err
	}
	if ipArg(ip) == nil {
		return d, false, nil
	}
	pg, err := s.sources(ctx, insight.SourceFilter{Range: r, IP: ip, PageSize: 1})
	if err != nil {
		return d, false, err
	}
	found := false
	for _, row := range pg.Rows {
		if row.IP == normIP(ip) {
			d.SourceRow = row
			found = true
			break
		}
	}
	if !found {
		return d, false, nil
	}

	// Attack chain: first event per stage.
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (session_stage) session_stage, ts, id,
		       coalesce(nullif(alert_reason,''), nullif(method || ' ' || uri, ' '), msg)
		FROM events
		WHERE source_ip = $1::inet AND ts >= $2 AND ts < $3 AND session_stage <> ''
		ORDER BY session_stage, ts`, ip, r.From, r.To)
	if err != nil {
		return d, false, err
	}
	for rows.Next() {
		var st insight.StageReached
		if err := rows.Scan(&st.Stage, &st.At, &st.EventID, &st.Summary); err != nil {
			rows.Close()
			return d, false, err
		}
		d.Chain = append(d.Chain, st)
	}
	rows.Close()
	sort.Slice(d.Chain, func(i, j int) bool {
		return tracer.StageRank(d.Chain[i].Stage) < tracer.StageRank(d.Chain[j].Stage)
	})

	if err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM events
		WHERE source_ip = $1::inet AND ts >= $2 AND ts < $3`, ip, r.From, r.To).Scan(&d.StepsTotal); err != nil {
		return d, false, err
	}
	page, size, start, _ := insight.StepWindow(page, size, d.StepsTotal)
	d.StepPage, d.StepSize = page, size
	d.Truncated = d.StepsTotal > size

	// Trail with running totals. Cumulative figures are computed over the whole
	// window; the page only selects which rows are returned.
	rows, err = s.pool.Query(ctx, `
		WITH t AS (
		  SELECT e.ts, e.id, e.protocol, e.surface, e.method, e.uri, coalesce(nullif(x.lure,''), e.lure) AS lure,
		         e.level, e.alert_reason, e.owasp_id, e.owasp_name, e.attack_type, e.session_stage,
		         coalesce(x.resp_status,0) AS rstatus, coalesce(x.req_bytes,0) AS rq, coalesce(x.resp_bytes,0) AS rs,
		         coalesce(x.held_ms,0) AS held, coalesce(x.llm_outcome,'') AS llm,
		         (sum(coalesce(x.held_ms,0)) OVER w)::bigint AS cum_held,
		         (sum(coalesce(x.resp_bytes,0)) OVER w / 4)::bigint AS cum_tok,
		         row_number() OVER (ORDER BY e.ts, e.id) AS rn
		  FROM events e LEFT JOIN exchanges x ON x.event_id = e.id
		  WHERE e.source_ip = $1::inet AND e.ts >= $2 AND e.ts < $3
		  WINDOW w AS (ORDER BY e.ts, e.id))
		SELECT ts, id, protocol, surface, method, uri, lure, level, alert_reason, owasp_id, owasp_name, attack_type, session_stage,
		       rstatus, rq, rs, held, llm, cum_held, cum_tok FROM t
		WHERE rn > $4 AND rn <= $5 ORDER BY ts, id`,
		ip, r.From, r.To, start, start+size)
	if err != nil {
		return d, false, err
	}
	for rows.Next() {
		var st insight.Step
		if err := rows.Scan(&st.Time, &st.EventID, &st.Protocol, &st.Surface, &st.Method, &st.URI, &st.Lure,
			&st.Level, &st.AlertReason, &st.OwaspID, &st.OwaspName, &st.AttackType, &st.Stage, &st.RespStatus, &st.ReqBytes, &st.RespBytes, &st.HeldMs, &st.LLMOutcome,
			&st.CumHeldMs, &st.CumTokens); err != nil {
			rows.Close()
			return d, false, err
		}
		st.CumHeldSeconds = st.CumHeldMs / 1000
		d.Steps = append(d.Steps, st)
	}
	rows.Close()
	if rows.Err() != nil {
		return d, false, rows.Err()
	}

	curveRows, err := s.pool.Query(ctx, `
		SELECT e.ts,
		       (sum(coalesce(x.held_ms,0)) OVER w)::bigint,
		       (sum(coalesce(x.resp_bytes,0)) OVER w / 4)::bigint
		FROM events e LEFT JOIN exchanges x ON x.event_id = e.id
		WHERE e.source_ip = $1::inet AND e.ts >= $2 AND e.ts < $3
		WINDOW w AS (ORDER BY e.ts, e.id)
		ORDER BY e.ts, e.id`, ip, r.From, r.To)
	if err != nil {
		return d, false, err
	}
	var curve []insight.Step
	for curveRows.Next() {
		var st insight.Step
		if err := curveRows.Scan(&st.Time, &st.CumHeldMs, &st.CumTokens); err != nil {
			curveRows.Close()
			return d, false, err
		}
		st.CumHeldSeconds = st.CumHeldMs / 1000
		curve = append(curve, st)
	}
	curveRows.Close()
	if curveRows.Err() != nil {
		return d, false, curveRows.Err()
	}
	d.Curve = insight.SampleCurve(curve)

	// Activity by bucket and most used lures.
	step := insight.BucketFor(r)
	rows, err = s.pool.Query(ctx, `
		SELECT (floor(extract(epoch FROM ts) / $4) * $4)::bigint, count(*), count(*) FILTER (WHERE level='alert')
		FROM events WHERE source_ip = $1::inet AND ts >= $2 AND ts < $3 GROUP BY 1`, ip, r.From, r.To, step.Seconds())
	if err != nil {
		return d, false, err
	}
	got := map[int64]insight.Bucket{}
	for rows.Next() {
		var b int64
		var bk insight.Bucket
		if err := rows.Scan(&b, &bk.Events, &bk.Alerts); err != nil {
			rows.Close()
			return d, false, err
		}
		got[b] = bk
	}
	rows.Close()
	d.Hourly = insight.FillBuckets(r, step, got)

	rows, err = s.pool.Query(ctx, `
		SELECT coalesce(nullif(lure,''), split_part(uri,'?',1)) AS l, count(*) FROM events
		WHERE source_ip = $1::inet AND ts >= $2 AND ts < $3 AND level='alert'
		GROUP BY 1 HAVING coalesce(nullif(lure,''), split_part(uri,'?',1)) <> ''
		ORDER BY 2 DESC LIMIT 8`, ip, r.From, r.To)
	if err != nil {
		return d, false, err
	}
	for rows.Next() {
		var nc insight.NamedCount
		if err := rows.Scan(&nc.Name, &nc.Count); err != nil {
			rows.Close()
			return d, false, err
		}
		d.TopLures = append(d.TopLures, nc)
	}
	rows.Close()
	if d.Chain == nil {
		d.Chain = []insight.StageReached{}
	}
	if d.Steps == nil {
		d.Steps = []insight.Step{}
	}
	return d, true, rows.Err()
}

func normIP(ip string) string {
	if a := ipArg(ip); a != nil {
		return a.(string)
	}
	return ip
}

// Events implements insight.Repository.
func (s *Store) Events(ctx context.Context, f insight.EventFilter) (insight.EventPage, error) {
	v, err := s.events(ctx, f)
	return v, wrapErr(err)
}

func (s *Store) events(ctx context.Context, f insight.EventFilter) (insight.EventPage, error) {
	var page insight.EventPage
	if err := s.check(); err != nil {
		return page, err
	}
	f.Page, f.PageSize = insight.ClampPage(f.Page, f.PageSize, 50, 200)
	page.Page, page.Size = f.Page, f.PageSize

	args := []any{f.Range.From, f.Range.To}
	conds := []string{"e.ts >= $1", "e.ts < $2"}
	add := func(cond string, v any) {
		args = append(args, v)
		conds = append(conds, strings.ReplaceAll(cond, "?", fmt.Sprintf("$%d", len(args))))
	}
	if f.Source != "" {
		if ipArg(f.Source) == nil {
			page.Rows = []insight.EventRow{}
			return page, nil
		}
		add("e.source_ip = ?::inet", f.Source)
	}
	switch f.Level {
	case "alert":
		conds = append(conds, "e.level = 'alert'")
	case "noise":
		conds = append(conds, "e.level <> 'alert'")
	}
	if f.Protocol != "" {
		add("e.protocol = ?", f.Protocol)
	}
	if f.Surface != "" {
		add("e.surface = ?", f.Surface)
	}
	if f.Owasp != "" {
		add("e.owasp_id = ?", f.Owasp)
	}
	if q := strings.TrimSpace(f.Q); q != "" {
		args = append(args, "%"+likeEscape(q)+"%")
		n := len(args)
		conds = append(conds, fmt.Sprintf("(host(e.source_ip) ILIKE $%d OR e.uri ILIKE $%d OR e.user_agent ILIKE $%d OR e.alert_reason ILIKE $%d OR e.owasp_name ILIKE $%d OR e.attack_type ILIKE $%d OR e.raw::text ILIKE $%d)", n, n, n, n, n, n, n))
	}
	args = append(args, f.PageSize, (f.Page-1)*f.PageSize)
	rows, err := s.pool.Query(ctx, `
		SELECT e.id, e.ts, e.protocol, coalesce(host(e.source_ip),''), e.surface, e.method, e.uri, e.level, e.alert_reason,
		       e.owasp_id, e.owasp_name, e.attack_type,
		       e.agent_class, e.session_stage, coalesce(x.resp_status,0), coalesce(x.resp_bytes,0), coalesce(x.held_ms,0),
		       count(*) OVER()
		FROM events e LEFT JOIN exchanges x ON x.event_id = e.id
		WHERE `+strings.Join(conds, " AND ")+
		fmt.Sprintf(" ORDER BY e.ts DESC, e.id LIMIT $%d OFFSET $%d", len(args)-1, len(args)), args...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		var er insight.EventRow
		var total int
		if err := rows.Scan(&er.ID, &er.Time, &er.Protocol, &er.Source, &er.Surface, &er.Method, &er.URI, &er.Level,
			&er.AlertReason, &er.OwaspID, &er.OwaspName, &er.AttackType, &er.Class, &er.Stage, &er.RespStatus, &er.RespBytes, &er.HeldMs, &total); err != nil {
			return page, err
		}
		page.Total = total
		g := geo.Lookup(er.Source)
		er.Country, er.CountryCode, er.Flag = g.Name, g.Code, g.Flag
		page.Rows = append(page.Rows, er)
	}
	if page.Rows == nil {
		page.Rows = []insight.EventRow{}
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	rows.Close()
	return page, s.fillAgentTypes(ctx, page.Rows)
}

// fillAgentTypes attaches the source's recognised AI agent framework to the
// events of one page.
func (s *Store) fillAgentTypes(ctx context.Context, rows []insight.EventRow) error {
	seen := map[string]bool{}
	var ips []string
	for _, r := range rows {
		if r.Source != "" && tracer.IsAgentClass(r.Class) && !seen[r.Source] {
			seen[r.Source] = true
			ips = append(ips, r.Source)
		}
	}
	if len(ips) == 0 {
		return nil
	}
	res, err := s.pool.Query(ctx, `SELECT host(ip), agent_type FROM sources WHERE ip = ANY($1::inet[]) AND agent_type <> ''`, ips)
	if err != nil {
		return err
	}
	defer res.Close()
	types := map[string]string{}
	for res.Next() {
		var ip, t string
		if err := res.Scan(&ip, &t); err != nil {
			return err
		}
		types[ip] = t
	}
	for i := range rows {
		rows[i].AgentType = tracer.VisibleAgentType(rows[i].Class, types[rows[i].Source])
	}
	return res.Err()
}

// Event implements insight.Repository.
func (s *Store) Event(ctx context.Context, id string) (insight.EventDetail, bool, error) {
	v, ok, err := s.event(ctx, id)
	return v, ok, wrapErr(err)
}

func (s *Store) event(ctx context.Context, id string) (insight.EventDetail, bool, error) {
	var d insight.EventDetail
	if err := s.check(); err != nil {
		return d, false, err
	}
	var raw []byte
	var rq, rs, rstatus *int
	var held *int64
	var preview, outcome, provider, model *string
	var truncated *bool
	var pin, pout, calls *int
	var llmMs *int64
	err := s.pool.QueryRow(ctx, `
		SELECT e.id, e.ts, e.protocol, coalesce(host(e.source_ip),''), e.surface, e.method, e.uri, e.level, e.alert_reason,
		       e.owasp_id, e.owasp_name, e.attack_type,
		       e.agent_class, e.session_stage, e.raw, x.req_bytes, x.resp_bytes, x.resp_status, x.held_ms,
		       x.resp_preview, x.resp_truncated, x.llm_outcome, x.llm_provider, x.llm_model,
		       x.llm_prompt_tokens, x.llm_completion_tokens, x.llm_ms, x.llm_calls, coalesce(s.agent_type,'')
		FROM events e LEFT JOIN exchanges x ON x.event_id = e.id LEFT JOIN sources s ON s.ip = e.source_ip
		WHERE e.id = $1`, id).
		Scan(&d.ID, &d.Time, &d.Protocol, &d.Source, &d.Surface, &d.Method, &d.URI, &d.Level, &d.AlertReason,
			&d.OwaspID, &d.OwaspName, &d.AttackType,
			&d.Class, &d.Stage, &raw, &rq, &rs, &rstatus, &held,
			&preview, &truncated, &outcome, &provider, &model, &pin, &pout, &llmMs, &calls, &d.AgentType)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, false, nil
	}
	if err != nil {
		return d, false, err
	}
	d.AgentType = tracer.VisibleAgentType(d.Class, d.AgentType)
	d.Raw = json.RawMessage(raw)
	g := geo.Lookup(d.Source)
	d.Country, d.Flag = g.Name, g.Flag
	if rq != nil {
		x := tracer.Exchange{ReqBytes: *rq, RespBytes: *rs, RespStatus: *rstatus, HeldMs: *held}
		if preview != nil {
			x.RespPreview = *preview
		}
		if truncated != nil {
			x.RespTruncated = *truncated
		}
		deref := func(p *string) string {
			if p == nil {
				return ""
			}
			return *p
		}
		x.Model.Outcome, x.Model.Provider, x.Model.Model = deref(outcome), deref(provider), deref(model)
		if pin != nil {
			x.Model.PromptTokens = *pin
		}
		if pout != nil {
			x.Model.CompletionTokens = *pout
		}
		if llmMs != nil {
			x.Model.Ms = *llmMs
		}
		if calls != nil {
			x.Model.Calls = *calls
		}
		d.Exchange = insight.ExchangeOf(x)
		d.RespStatus, d.RespBytes, d.HeldMs = *rstatus, *rs, *held
	}
	return d, true, nil
}

// Surfaces implements insight.Repository.
func (s *Store) Surfaces(ctx context.Context, r insight.Range) ([]insight.SurfaceRow, error) {
	v, err := s.surfaces(ctx, r)
	return v, wrapErr(err)
}

func (s *Store) surfaces(ctx context.Context, r insight.Range) ([]insight.SurfaceRow, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `
		WITH e AS (
		  SELECT surface, max(protocol) AS protocol, count(*) AS req,
		         count(*) FILTER (WHERE level='alert') AS al, count(DISTINCT source_ip) FILTER (WHERE level='alert') AS src
		  FROM events WHERE ts >= $1 AND ts < $2 AND surface <> '' GROUP BY surface),
		x AS (
		  SELECT surface, count(*) AS n, sum(held_ms) AS held, sum(req_bytes) AS rq, sum(resp_bytes) AS rs
		  FROM exchanges WHERE ts >= $1 AND ts < $2 GROUP BY surface)
		SELECT e.surface, e.protocol, e.req, e.al, e.src, coalesce(x.n,0), coalesce(x.held,0), coalesce(x.rq,0), coalesce(x.rs,0)
		FROM e LEFT JOIN x USING (surface) ORDER BY e.req DESC`, r.From, r.To)
	if err != nil {
		return nil, err
	}
	out := []insight.SurfaceRow{}
	idx := map[string]int{}
	for rows.Next() {
		var sr insight.SurfaceRow
		var n int
		var held, rq, rs int64
		if err := rows.Scan(&sr.Surface, &sr.Protocol, &sr.Requests, &sr.Alerts, &sr.Sources, &n, &held, &rq, &rs); err != nil {
			rows.Close()
			return nil, err
		}
		addCost(&sr.Cost, n, held, rq, rs)
		idx[sr.Surface] = len(out)
		out = append(out, sr)
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, rows.Err()
	}

	rows, err = s.pool.Query(ctx, `
		SELECT surface, coalesce(nullif(lure,''), split_part(uri,'?',1)) AS l, count(*) FROM events
		WHERE ts >= $1 AND ts < $2 AND surface <> '' AND level='alert'
		GROUP BY 1,2 HAVING coalesce(nullif(lure,''), split_part(uri,'?',1)) <> ''
		ORDER BY 1, 3 DESC`, r.From, r.To)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var surf, l string
		var n int
		if err := rows.Scan(&surf, &l, &n); err != nil {
			return nil, err
		}
		if i, ok := idx[surf]; ok && len(out[i].TopLures) < 3 {
			out[i].TopLures = append(out[i].TopLures, insight.NamedCount{Name: l, Count: n})
		}
	}
	return out, rows.Err()
}

// HitIPs implements insight.Repository.
func (s *Store) HitIPs(ctx context.Context, r insight.Range, class string) ([]string, error) {
	v, err := s.hitIPs(ctx, r, class)
	return v, wrapErr(err)
}

func (s *Store) hitIPs(ctx context.Context, r insight.Range, class string) ([]string, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	args := []any{r.From, r.To}
	join := ""
	if class != "" {
		args = append(args, class)
		join = " JOIN sources s ON s.ip = e.source_ip AND s.class = $3"
	}
	rows, err := s.pool.Query(ctx, `
		SELECT host(e.source_ip) FROM events e`+join+`
		WHERE e.ts >= $1 AND e.ts < $2 AND e.level = 'alert' AND e.source_ip IS NOT NULL
		GROUP BY e.source_ip ORDER BY max(e.ts) DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

// wrapErr maps connection-level failures to insight.ErrNotReady so the
// dashboard reports "database unavailable" instead of a generic server error.
func wrapErr(err error) error {
	if err == nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return err
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if strings.HasPrefix(pgErr.Code, "08") || strings.HasPrefix(pgErr.Code, "57") || strings.HasPrefix(pgErr.Code, "53") {
			return fmt.Errorf("%w: %v", insight.ErrNotReady, err)
		}
		return err
	}
	var ne net.Error
	if errors.As(err, &ne) || pgconn.SafeToRetry(err) || strings.Contains(err.Error(), "closed pool") ||
		strings.Contains(err.Error(), "failed to connect") || strings.Contains(err.Error(), "conn closed") {
		return fmt.Errorf("%w: %v", insight.ErrNotReady, err)
	}
	return err
}
