package insight

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/edgeview/edgeview/v3/internal/geo"
	"github.com/edgeview/edgeview/v3/internal/tracer"
)

// Memory is the Repository used when no database is configured. It keeps the
// most recent events in RAM (lost on restart, except what history replay
// restores) and answers every query by scanning them.
type Memory struct {
	mu        sync.RWMutex
	max       int
	events    []tracer.Event
	exchanges map[string]tracer.Exchange
}

var _ Repository = (*Memory)(nil)

// NewMemory creates a memory repository holding at most max events.
func NewMemory(max int) *Memory {
	if max <= 0 {
		max = 20000
	}
	return &Memory{max: max, exchanges: make(map[string]tracer.Exchange)}
}

// Kind implements Repository.
func (m *Memory) Kind() string { return "memory" }

// Attach subscribes the repository to the tracer's live events.
func (m *Memory) Attach() {
	tracer.AddEventSink(m.AddEvent)
	tracer.AddExchangeSink(m.AddExchange)
}

// AddEvent stores an event (oldest evicted beyond the cap).
func (m *Memory) AddEvent(e tracer.Event) {
	tracer.EnsureOWASP(&e)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e)
	if over := len(m.events) - m.max; over > 0 {
		for _, old := range m.events[:over] {
			delete(m.exchanges, old.ID)
		}
		m.events = append(m.events[:0], m.events[over:]...)
	}
}

// AddExchange stores the answer to an event.
func (m *Memory) AddExchange(x tracer.Exchange) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.exchanges[x.EventID] = x
}

func evTime(e tracer.Event) time.Time {
	t, err := time.Parse(time.RFC3339, e.DateTime)
	if err != nil {
		return time.Time{}
	}
	return t
}

func evSource(e tracer.Event) string {
	if e.SourceIp != "" {
		return e.SourceIp
	}
	h := e.RemoteAddr
	if i := strings.LastIndex(h, ":"); i > 0 && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	return strings.Trim(h, "[]")
}

func (r Range) has(t time.Time) bool { return !t.Before(r.From) && t.Before(r.To) }

// view is an immutable copy of what a query needs.
type view struct {
	events    []tracer.Event
	exchanges map[string]tracer.Exchange
}

func (m *Memory) snapshot(r Range) view {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v := view{exchanges: make(map[string]tracer.Exchange)}
	for _, e := range m.events {
		if r.has(evTime(e)) {
			v.events = append(v.events, e)
			if x, ok := m.exchanges[e.ID]; ok {
				v.exchanges[e.ID] = x
			}
		}
	}
	return v
}

type srcAgg struct {
	row     SourceRow
	rank    int
	protos  map[string]bool
	surfs   map[string]bool
	held    int64
	req     int64
	resp    int64
	events  []tracer.Event
	lastEvt time.Time
}

func (v view) sources(r Range) map[string]*srcAgg {
	out := map[string]*srcAgg{}
	for _, e := range v.events {
		if !tracer.IsAlertEvent(e) {
			continue
		}
		ip := evSource(e)
		if ip == "" {
			continue
		}
		ts := evTime(e)
		a, ok := out[ip]
		if !ok {
			a = &srcAgg{protos: map[string]bool{}, surfs: map[string]bool{}, rank: -1}
			a.row = SourceRow{IP: ip, FirstSeen: ts, LastSeen: ts, Class: "unknown", Stage: "recon", Signals: []string{}}
			c := geo.Lookup(ip)
			a.row.Country, a.row.CountryCode, a.row.Flag = c.Name, c.Code, c.Flag
			out[ip] = a
		}
		a.events = append(a.events, e)
		a.row.Requests++
		a.row.Alerts++
		if ts.Before(a.row.FirstSeen) {
			a.row.FirstSeen = ts
		}
		if e.Protocol != "" {
			a.protos[e.Protocol] = true
		}
		if e.Description != "" {
			a.surfs[e.Description] = true
		}
		if !ts.Before(a.lastEvt) {
			a.lastEvt = ts
			a.row.LastSeen = ts
			if c := e.Metadata["agent_class"]; c != "" {
				a.row.Class = c
			}
			a.row.AgentScore, _ = strconv.Atoi(e.Metadata["agent_score"])
			if sg := e.Metadata["agent_signals"]; sg != "" {
				a.row.Signals = strings.Split(sg, ",")
			}
			if e.UserAgent != "" {
				a.row.UserAgent = e.UserAgent
			}
		}
		if t := e.Metadata["agent_type"]; t != "" {
			a.row.AgentType = t
		}
		if rk := tracer.StageRank(e.Metadata["session_stage"]); rk > a.rank {
			a.rank = rk
			a.row.Stage = e.Metadata["session_stage"]
		}
		if x, ok := v.exchanges[e.ID]; ok {
			a.row.Cost.Exchanges++
			a.held += x.HeldMs
			a.req += int64(x.ReqBytes)
			a.resp += int64(x.RespBytes)
		}
	}
	for _, a := range out {
		for p := range a.protos {
			a.row.Protocols = append(a.row.Protocols, p)
		}
		sort.Strings(a.row.Protocols)
		a.row.Surfaces = len(a.surfs)
		a.row.AgentType = tracer.VisibleAgentType(a.row.Class, a.row.AgentType)
		setCost(&a.row.Cost, a.row.Cost.Exchanges, a.held, a.req, a.resp)
	}
	return out
}

func setCost(c *Cost, n int, heldMs, req, resp int64) {
	c.Exchanges = n
	c.HeldMs = heldMs
	c.HeldSeconds = heldMs / 1000
	c.BytesSent = req
	c.BytesReceived = resp
	c.EstTokensRead = int64(tracer.EstimateTokens(int(resp)))
	c.EstTokensWrote = int64(tracer.EstimateTokens(int(req)))
}

func featureOf(reason string) string {
	if i := strings.IndexAny(reason, ":(：（"); i >= 0 {
		return reason[:i]
	}
	return reason
}

func leadURI(e tracer.Event) string {
	return strings.SplitN(e.RequestURI, "?", 2)[0]
}

func lureOf(e tracer.Event) string {
	if e.Handler != "" {
		return e.Handler
	}
	return leadURI(e)
}

func bucketKey(t time.Time, step time.Duration) int64 {
	return t.Unix() / int64(step.Seconds()) * int64(step.Seconds())
}

// Overview implements Repository.
func (m *Memory) Overview(_ context.Context, r Range) (Overview, error) {
	v := m.snapshot(r)
	o := Overview{Range: r, ByClass: map[string]int{}, ByStage: map[string]int{}}
	step := BucketFor(r)
	o.BucketSecs = int(step.Seconds())
	got := map[int64]Bucket{}
	surfaces := map[string]bool{}
	feats := map[string]int{}
	owaspN := map[string]*OwaspCount{}
	owaspTech := map[string]map[string]int{}
	for _, e := range v.events {
		o.Events++
		b := got[bucketKey(evTime(e), step)]
		b.Events++
		if tracer.IsAlertEvent(e) {
			o.Alerts++
			b.Alerts++
			if e.AlertReason != "" {
				feats[featureOf(e.AlertReason)]++
			}
		}
		if e.OwaspID != "" {
			oc := owaspN[e.OwaspID]
			if oc == nil {
				oc = &OwaspCount{ID: e.OwaspID, Name: e.OwaspName}
				owaspN[e.OwaspID] = oc
			}
			oc.Count++
			if owaspTech[e.OwaspID] == nil {
				owaspTech[e.OwaspID] = map[string]int{}
			}
			owaspTech[e.OwaspID][e.AttackType]++
		}
		got[bucketKey(evTime(e), step)] = b
		if e.Description != "" {
			surfaces[e.Description] = true
		}
	}
	o.Surfaces = len(surfaces)
	o.Trend = FillBuckets(r, step, got)

	cc := map[string]*CountryCount{}
	for ip, a := range v.sources(r) {
		o.Sources++
		o.ByClass[a.row.Class]++
		o.ByStage[a.row.Stage]++
		key := a.row.CountryCode
		if key == "" {
			key = "??"
		}
		c, ok := cc[key]
		if !ok {
			name := a.row.Country
			if name == "" {
				name = "Unknown"
			}
			c = &CountryCount{Code: a.row.CountryCode, Name: name, Flag: a.row.Flag}
			cc[key] = c
		}
		c.Count++
		_ = ip
	}
	for _, c := range cc {
		o.Countries = append(o.Countries, *c)
	}
	sort.Slice(o.Countries, func(i, j int) bool { return o.Countries[i].Count > o.Countries[j].Count })
	if len(o.Countries) > 24 {
		o.Countries = o.Countries[:24]
	}
	for k, n := range feats {
		o.Features = append(o.Features, NamedCount{Name: k, Count: n})
	}
	sort.Slice(o.Features, func(i, j int) bool {
		if o.Features[i].Count != o.Features[j].Count {
			return o.Features[i].Count > o.Features[j].Count
		}
		return o.Features[i].Name < o.Features[j].Name
	})
	if len(o.Features) > 8 {
		o.Features = o.Features[:8]
	}
	for _, oc := range owaspN {
		techs := owaspTech[oc.ID]
		if len(techs) == 1 {
			for tech := range techs {
				oc.Technique = tech
			}
		} else if len(techs) > 1 {
			oc.Technique = "多种尝试"
		}
		o.Owasp = append(o.Owasp, *oc)
	}
	sort.Slice(o.Owasp, func(i, j int) bool {
		if o.Owasp[i].Count != o.Owasp[j].Count {
			return o.Owasp[i].Count > o.Owasp[j].Count
		}
		return o.Owasp[i].ID < o.Owasp[j].ID
	})
	var held, req, resp int64
	for _, x := range v.exchanges {
		o.Cost.Exchanges++
		held += x.HeldMs
		req += int64(x.ReqBytes)
		resp += int64(x.RespBytes)
	}
	setCost(&o.Cost, o.Cost.Exchanges, held, req, resp)
	o.Held = heldRows(v, r)
	o.Normalize()
	return o, nil
}

func heldRows(v view, r Range) []HeldRow {
	type agg struct {
		held, req int
		behavior  map[string]int
		class     string
		stage     string
		agentType string
	}
	by := map[string]*agg{}
	for _, e := range v.events {
		ip := evSource(e)
		if ip == "" {
			continue
		}
		a := by[ip]
		if a == nil {
			a = &agg{behavior: map[string]int{}, class: "unknown", stage: "recon"}
			by[ip] = a
		}
		a.req++
		if x, ok := v.exchanges[e.ID]; ok {
			a.held += int(x.HeldMs)
		}
		if c := e.Metadata["agent_class"]; c != "" {
			a.class = c
		}
		if st := e.Metadata["session_stage"]; st != "" {
			a.stage = st
		}
		if t := e.Metadata["agent_type"]; t != "" {
			a.agentType = t
		}
		name := lureOf(e)
		if name == "" {
			name = featureOf(e.AlertReason)
		}
		if name == "" {
			name = leadURI(e)
		}
		if name != "" {
			a.behavior[name]++
		}
	}
	out := make([]HeldRow, 0, len(by))
	for ip, a := range by {
		row := HeldRow{IP: ip, HeldSeconds: int64(a.held / 1000), HeldMs: int64(a.held), Requests: a.req, Class: a.class, Stage: a.stage,
			AgentType: tracer.VisibleAgentType(a.class, a.agentType)}
		c := geo.Lookup(ip)
		row.Country, row.CountryCode, row.Flag = c.Name, c.Code, c.Flag
		best, n := "", 0
		for name, count := range a.behavior {
			if count > n || (count == n && (best == "" || name < best)) {
				best, n = name, count
			}
		}
		row.Behavior = best
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HeldMs != out[j].HeldMs {
			return out[i].HeldMs > out[j].HeldMs
		}
		if out[i].Requests != out[j].Requests {
			return out[i].Requests > out[j].Requests
		}
		return out[i].IP < out[j].IP
	})
	if len(out) > 100 {
		out = out[:100]
	}
	_ = r
	return out
}

func sparkOf(a *srcAgg, r Range) []int {
	const n = 24
	spark := make([]int, n)
	span := r.To.Sub(r.From).Seconds()
	for _, e := range a.events {
		i := int(evTime(e).Sub(r.From).Seconds() / span * n)
		if i >= n {
			i = n - 1
		}
		if i >= 0 {
			spark[i]++
		}
	}
	return spark
}

// Sources implements Repository.
func (m *Memory) Sources(_ context.Context, f SourceFilter) (SourcePage, error) {
	f.Page, f.PageSize = ClampPage(f.Page, f.PageSize, 30, 100)
	page := SourcePage{Page: f.Page, Size: f.PageSize, ByClass: map[string]int{}, Rows: []SourceRow{}}
	q := strings.ToLower(strings.TrimSpace(f.Q))
	var matched []*srcAgg
	for _, a := range m.snapshot(f.Range).sources(f.Range) {
		if f.IP != "" && a.row.IP != f.IP {
			continue
		}
		if f.IP == "" && q != "" &&
			!strings.Contains(a.row.IP, q) &&
			!strings.Contains(strings.ToLower(a.row.UserAgent), q) &&
			!strings.Contains(strings.ToLower(a.row.AgentType), q) &&
			!strings.Contains(strings.ToLower(strings.Join(a.row.Signals, ",")), q) {
			continue
		}
		page.ByClass[a.row.Class]++
		if f.Class != "" && a.row.Class != f.Class {
			continue
		}
		matched = append(matched, a)
	}
	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		switch f.Sort {
		case "score":
			if a.row.AgentScore != b.row.AgentScore {
				return a.row.AgentScore > b.row.AgentScore
			}
		case "held":
			if a.row.Cost.HeldMs != b.row.Cost.HeldMs {
				return a.row.Cost.HeldMs > b.row.Cost.HeldMs
			}
		case "requests":
			if a.row.Requests != b.row.Requests {
				return a.row.Requests > b.row.Requests
			}
		}
		if !a.row.LastSeen.Equal(b.row.LastSeen) {
			return a.row.LastSeen.After(b.row.LastSeen)
		}
		return a.row.IP < b.row.IP
	})
	page.Total = len(matched)
	lo := (f.Page - 1) * f.PageSize
	if lo > len(matched) {
		lo = len(matched)
	}
	hi := lo + f.PageSize
	if hi > len(matched) {
		hi = len(matched)
	}
	for _, a := range matched[lo:hi] {
		a.row.Spark = sparkOf(a, f.Range)
		page.Rows = append(page.Rows, a.row)
	}
	return page, nil
}

// SourceDetail implements Repository.
func (m *Memory) SourceDetail(_ context.Context, ip string, r Range, page, size int) (SourceDetail, bool, error) {
	var d SourceDetail
	v := m.snapshot(r)
	a, ok := v.sources(r)[ip]
	if !ok {
		return d, false, nil
	}
	a.row.Spark = sparkOf(a, r)
	d.SourceRow = a.row

	var all []tracer.Event
	for _, e := range v.events {
		if evSource(e) == ip {
			all = append(all, e)
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return evTime(all[i]).Before(evTime(all[j])) })

	seen := map[string]bool{}
	var cumHeld int64
	var cumResp int64
	steps := make([]Step, 0, len(all))
	lures := map[string]int{}
	step := BucketFor(r)
	got := map[int64]Bucket{}
	for _, e := range all {
		x := v.exchanges[e.ID]
		cumHeld += x.HeldMs
		cumResp += int64(x.RespBytes)
		st := e.Metadata["session_stage"]
		if st != "" && !seen[st] {
			seen[st] = true
			sum := e.AlertReason
			if sum == "" {
				sum = strings.TrimSpace(e.HTTPMethod + " " + e.RequestURI)
			}
			d.Chain = append(d.Chain, StageReached{Stage: st, At: evTime(e), EventID: e.ID, Summary: sum})
		}
		lure := x.Lure
		if lure == "" {
			lure = e.Handler
		}
		steps = append(steps, Step{
			Time: evTime(e), EventID: e.ID, Protocol: e.Protocol, Surface: e.Description, Method: e.HTTPMethod,
			URI: e.RequestURI, Lure: lure, Level: levelOf(e), AlertReason: e.AlertReason,
			OwaspID: e.OwaspID, OwaspName: e.OwaspName, AttackType: e.AttackType, Stage: st,
			RespStatus: x.RespStatus, ReqBytes: x.ReqBytes, RespBytes: x.RespBytes, HeldMs: x.HeldMs,
			LLMOutcome:     x.Model.Outcome,
			CumHeldSeconds: cumHeld / 1000, CumHeldMs: cumHeld, CumTokens: cumResp / 4,
		})
		b := got[bucketKey(evTime(e), step)]
		b.Events++
		if tracer.IsAlertEvent(e) {
			b.Alerts++
			if l := lureOf(e); l != "" {
				lures[l]++
			}
		}
		got[bucketKey(evTime(e), step)] = b
	}
	sort.Slice(d.Chain, func(i, j int) bool { return tracer.StageRank(d.Chain[i].Stage) < tracer.StageRank(d.Chain[j].Stage) })
	d.StepsTotal = len(steps)
	d.Curve = SampleCurve(steps)
	page, size, start, end := StepWindow(page, size, len(steps))
	d.StepPage, d.StepSize = page, size
	d.Truncated = len(steps) > size
	d.Steps = steps[start:end]
	if d.Chain == nil {
		d.Chain = []StageReached{}
	}
	d.Hourly = FillBuckets(r, step, got)
	for k, n := range lures {
		d.TopLures = append(d.TopLures, NamedCount{Name: k, Count: n})
	}
	sort.Slice(d.TopLures, func(i, j int) bool {
		if d.TopLures[i].Count != d.TopLures[j].Count {
			return d.TopLures[i].Count > d.TopLures[j].Count
		}
		return d.TopLures[i].Name < d.TopLures[j].Name
	})
	if len(d.TopLures) > 8 {
		d.TopLures = d.TopLures[:8]
	}
	return d, true, nil
}

func levelOf(e tracer.Event) string {
	if tracer.IsAlertEvent(e) {
		return "alert"
	}
	return e.Level
}

func rowOf(e tracer.Event, x tracer.Exchange, hasX bool) EventRow {
	row := EventRow{
		ID: e.ID, Time: evTime(e), Protocol: e.Protocol, Source: evSource(e), Surface: e.Description,
		Method: e.HTTPMethod, URI: e.RequestURI, Level: levelOf(e), AlertReason: e.AlertReason,
		OwaspID: e.OwaspID, OwaspName: e.OwaspName, AttackType: e.AttackType,
		Class: e.Metadata["agent_class"], Stage: e.Metadata["session_stage"],
		AgentType: tracer.VisibleAgentType(e.Metadata["agent_class"], e.Metadata["agent_type"]),
	}
	c := geo.Lookup(row.Source)
	row.Country, row.CountryCode, row.Flag = c.Name, c.Code, c.Flag
	if hasX {
		row.RespStatus, row.RespBytes, row.HeldMs = x.RespStatus, x.RespBytes, x.HeldMs
	}
	return row
}

// Events implements Repository.
func (m *Memory) Events(_ context.Context, f EventFilter) (EventPage, error) {
	f.Page, f.PageSize = ClampPage(f.Page, f.PageSize, 50, 200)
	page := EventPage{Page: f.Page, Size: f.PageSize, Rows: []EventRow{}}
	v := m.snapshot(f.Range)
	q := strings.ToLower(strings.TrimSpace(f.Q))
	var rows []EventRow
	for _, e := range v.events {
		if f.Source != "" && evSource(e) != f.Source {
			continue
		}
		alert := tracer.IsAlertEvent(e)
		if (f.Level == "alert" && !alert) || (f.Level == "noise" && alert) {
			continue
		}
		if f.Protocol != "" && e.Protocol != f.Protocol {
			continue
		}
		if f.Surface != "" && e.Description != f.Surface {
			continue
		}
		if f.Owasp != "" && e.OwaspID != f.Owasp {
			continue
		}
		if q != "" {
			hay := strings.ToLower(strings.Join([]string{evSource(e), e.RequestURI, e.UserAgent, e.AlertReason,
				e.OwaspID, e.OwaspName, e.AttackType,
				e.Command, e.Body, e.Headers, e.Handler, e.User, e.Password}, "\n"))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		x, ok := v.exchanges[e.ID]
		rows = append(rows, rowOf(e, x, ok))
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Time.After(rows[j].Time) })
	page.Total = len(rows)
	lo := (f.Page - 1) * f.PageSize
	if lo > len(rows) {
		lo = len(rows)
	}
	hi := lo + f.PageSize
	if hi > len(rows) {
		hi = len(rows)
	}
	page.Rows = append(page.Rows, rows[lo:hi]...)
	types := map[string]string{}
	for _, e := range v.events {
		if t := e.Metadata["agent_type"]; t != "" {
			types[evSource(e)] = t
		}
	}
	for i := range page.Rows {
		r := &page.Rows[i]
		if r.AgentType == "" {
			r.AgentType = tracer.VisibleAgentType(r.Class, types[r.Source])
		}
	}
	return page, nil
}

// Event implements Repository.
func (m *Memory) Event(_ context.Context, id string) (EventDetail, bool, error) {
	var d EventDetail
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := len(m.events) - 1; i >= 0; i-- {
		e := m.events[i]
		if e.ID != id {
			continue
		}
		x, ok := m.exchanges[id]
		d.EventRow = rowOf(e, x, ok)
		if d.AgentType == "" && tracer.IsAgentClass(d.Class) {
			for j := len(m.events) - 1; j >= 0; j-- {
				if t := m.events[j].Metadata["agent_type"]; t != "" && evSource(m.events[j]) == d.Source {
					d.AgentType = t
					break
				}
			}
		}
		if ok {
			d.Exchange = ExchangeOf(x)
		}
		raw, _ := json.Marshal(e)
		d.Raw = raw
		return d, true, nil
	}
	return d, false, nil
}

// Surfaces implements Repository.
func (m *Memory) Surfaces(_ context.Context, r Range) ([]SurfaceRow, error) {
	v := m.snapshot(r)
	type agg struct {
		row    SurfaceRow
		srcs   map[string]bool
		held   int64
		req    int64
		resp   int64
		nx     int
		lures  map[string]int
		protos map[string]int
	}
	by := map[string]*agg{}
	for _, e := range v.events {
		if e.Description == "" {
			continue
		}
		a, ok := by[e.Description]
		if !ok {
			a = &agg{row: SurfaceRow{Surface: e.Description, Protocol: e.Protocol}, srcs: map[string]bool{}, lures: map[string]int{}}
			by[e.Description] = a
		}
		a.row.Requests++
		if tracer.IsAlertEvent(e) {
			a.row.Alerts++
			a.srcs[evSource(e)] = true
			if l := lureOf(e); l != "" {
				a.lures[l]++
			}
		}
		if x, ok := v.exchanges[e.ID]; ok {
			a.nx++
			a.held += x.HeldMs
			a.req += int64(x.ReqBytes)
			a.resp += int64(x.RespBytes)
		}
	}
	out := []SurfaceRow{}
	for _, a := range by {
		a.row.Sources = len(a.srcs)
		setCost(&a.row.Cost, a.nx, a.held, a.req, a.resp)
		for k, n := range a.lures {
			a.row.TopLures = append(a.row.TopLures, NamedCount{Name: k, Count: n})
		}
		sort.Slice(a.row.TopLures, func(i, j int) bool {
			if a.row.TopLures[i].Count != a.row.TopLures[j].Count {
				return a.row.TopLures[i].Count > a.row.TopLures[j].Count
			}
			return a.row.TopLures[i].Name < a.row.TopLures[j].Name
		})
		if len(a.row.TopLures) > 3 {
			a.row.TopLures = a.row.TopLures[:3]
		}
		out = append(out, a.row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Requests != out[j].Requests {
			return out[i].Requests > out[j].Requests
		}
		return out[i].Surface < out[j].Surface
	})
	return out, nil
}

// HitIPs implements Repository.
func (m *Memory) HitIPs(_ context.Context, r Range, class string) ([]string, error) {
	var rows []*srcAgg
	for _, a := range m.snapshot(r).sources(r) {
		if class == "" || a.row.Class == class {
			rows = append(rows, a)
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if !rows[i].row.LastSeen.Equal(rows[j].row.LastSeen) {
			return rows[i].row.LastSeen.After(rows[j].row.LastSeen)
		}
		return rows[i].row.IP < rows[j].row.IP
	})
	out := make([]string, len(rows))
	for i, a := range rows {
		out[i] = a.row.IP
	}
	return out, nil
}
