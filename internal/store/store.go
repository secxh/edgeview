// Package store persists honeypot events to PostgreSQL and serves the
// dashboard's read model from it.
//
// Design rules, because this runs inside an Internet-facing honeypot:
//   - Writing never blocks or slows a request. Events are queued (bounded) and
//     written in batches by one goroutine; when the queue is full or the
//     database is down for long, events are dropped and counted rather than
//     back-pressuring the honeypot. The JSON log file remains the system of
//     record of last resort.
//   - The database being unavailable at start-up is not fatal: connecting and
//     migrating are retried in the background.
//   - Everything stored is attacker-controlled, so text is sanitised (NUL bytes
//     and invalid UTF-8 are rejected by PostgreSQL) and every query is
//     parameterised.
package store

import (
	"context"
	"embed"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/edgeview/edgeview/v3/internal/insight"
	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	log "github.com/sirupsen/logrus"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// ErrNotReady is returned by reads while the database is unreachable or still
// being migrated.
var ErrNotReady = insight.ErrNotReady

// Config configures the store.
type Config struct {
	DSN           string
	RetentionDays int           // 0 = keep forever
	QueueSize     int           // default 20000
	BatchSize     int           // default 500
	FlushInterval time.Duration // default 1s
}

func (c *Config) defaults() {
	if c.QueueSize <= 0 {
		c.QueueSize = 20000
	}
	if c.BatchSize <= 0 {
		c.BatchSize = 500
	}
	if c.FlushInterval <= 0 {
		c.FlushInterval = time.Second
	}
}

var (
	metricsOnce    sync.Once
	mWritten       *prometheus.CounterVec
	mDropped       prometheus.Counter
	mErrors        prometheus.Counter
	mQueueDepth    prometheus.Gauge
	mReady         prometheus.Gauge
	mFlushDuration prometheus.Histogram
)

func initMetrics() {
	metricsOnce.Do(func() {
		mWritten = promauto.NewCounterVec(prometheus.CounterOpts{
			Namespace: "edgeview", Subsystem: "store", Name: "written_total",
			Help: "Rows written to PostgreSQL, by kind.",
		}, []string{"kind"})
		mDropped = promauto.NewCounter(prometheus.CounterOpts{
			Namespace: "edgeview", Subsystem: "store", Name: "dropped_total",
			Help: "Events dropped because the write queue was full or the database kept failing.",
		})
		mErrors = promauto.NewCounter(prometheus.CounterOpts{
			Namespace: "edgeview", Subsystem: "store", Name: "errors_total",
			Help: "Failed PostgreSQL batch writes.",
		})
		mQueueDepth = promauto.NewGauge(prometheus.GaugeOpts{
			Namespace: "edgeview", Subsystem: "store", Name: "queue_depth",
			Help: "Items waiting to be written.",
		})
		mReady = promauto.NewGauge(prometheus.GaugeOpts{
			Namespace: "edgeview", Subsystem: "store", Name: "ready",
			Help: "1 when the database is connected and migrated.",
		})
		mFlushDuration = promauto.NewHistogram(prometheus.HistogramOpts{
			Namespace: "edgeview", Subsystem: "store", Name: "flush_seconds",
			Help:    "Duration of batch writes.",
			Buckets: prometheus.DefBuckets,
		})
	})
}

type item struct {
	ev *tracer.Event
	ex *tracer.Exchange
}

// Store is the PostgreSQL event store.
type Store struct {
	cfg  Config
	pool *pgxpool.Pool

	queue   chan item
	ready   atomic.Bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	closeMu sync.Once
}

// Open validates the DSN and starts the background workers. It does not wait
// for the database: see Ready.
func Open(cfg Config) (*Store, error) {
	cfg.defaults()
	initMetrics()
	pc, err := pgxpool.ParseConfig(cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("invalid database DSN: %w", err)
	}
	pc.MaxConns = 16
	pc.MinConns = 1
	pc.MaxConnLifetime = time.Hour
	pc.HealthCheckPeriod = 30 * time.Second
	pc.ConnConfig.ConnectTimeout = 5 * time.Second
	pool, err := pgxpool.NewWithConfig(context.Background(), pc)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Store{cfg: cfg, pool: pool, queue: make(chan item, cfg.QueueSize), cancel: cancel}
	s.wg.Add(2)
	go s.connectLoop(ctx)
	go s.writeLoop(ctx)
	return s, nil
}

// Ready reports whether the database is connected and migrated.
func (s *Store) Ready() bool { return s.ready.Load() }

// Kind implements insight.Repository.
func (s *Store) Kind() string { return "postgres" }

// WaitReady blocks until the store is ready or the timeout passes (tests, CLI).
func (s *Store) WaitReady(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if s.Ready() {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return s.Ready()
}

func (s *Store) connectLoop(ctx context.Context) {
	defer s.wg.Done()
	backoff := time.Second
	for {
		err := s.connectAndMigrate(ctx)
		if err == nil {
			s.ready.Store(true)
			mReady.Set(1)
			log.Info("PostgreSQL event store ready")
			go s.retentionLoop(ctx)
			return
		}
		log.Warnf("PostgreSQL event store not ready (will retry): %s", err.Error())
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func (s *Store) connectAndMigrate(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := s.pool.Ping(cctx); err != nil {
		return err
	}
	return s.migrate(cctx)
}

// migrate applies the embedded migrations in order under an advisory lock so
// several instances starting together do not race.
func (s *Store) migrate(ctx context.Context) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()

	const lockID = 7461001
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", lockID); err != nil {
		return err
	}
	defer conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", lockID)

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		version, err := strconv.Atoi(strings.SplitN(name, "_", 2)[0])
		if err != nil {
			return fmt.Errorf("bad migration name %q", name)
		}
		var applied bool
		if err := conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version=$1)", version).Scan(&applied); err != nil {
			return err
		}
		if applied {
			continue
		}
		sqlText, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sqlText)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations(version) VALUES ($1)", version); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		log.Infof("Applied database migration %s", name)
	}
	return nil
}

// AddEvent queues an event for writing. It never blocks.
func (s *Store) AddEvent(e tracer.Event) { s.enqueue(item{ev: &e}) }

// AddExchange queues an exchange for writing. It never blocks.
func (s *Store) AddExchange(x tracer.Exchange) { s.enqueue(item{ex: &x}) }

func (s *Store) enqueue(it item) {
	select {
	case s.queue <- it:
	default:
		mDropped.Inc()
	}
}

// enqueueBlocking is for bulk imports, which may wait for queue space.
func (s *Store) enqueueBlocking(ctx context.Context, it item) bool {
	select {
	case s.queue <- it:
		return true
	case <-ctx.Done():
		return false
	}
}

// Attach registers the store as a tracer sink so every live event and exchange
// is persisted.
func (s *Store) Attach() {
	tracer.AddEventSink(s.AddEvent)
	tracer.AddExchangeSink(s.AddExchange)
}

// Close stops the workers, flushing what is queued (best effort, 5s).
func (s *Store) Close() {
	s.closeMu.Do(func() {
		s.cancel()
		s.wg.Wait()
		s.pool.Close()
	})
}

func (s *Store) retentionLoop(ctx context.Context) {
	if s.cfg.RetentionDays <= 0 {
		return
	}
	run := func() {
		cutoff := time.Now().Add(-time.Duration(s.cfg.RetentionDays) * 24 * time.Hour)
		for _, q := range []string{
			"DELETE FROM events WHERE ctid IN (SELECT ctid FROM events WHERE ts < $1 LIMIT 20000)",
			"DELETE FROM exchanges WHERE ctid IN (SELECT ctid FROM exchanges WHERE ts < $1 LIMIT 20000)",
		} {
			for {
				tag, err := s.pool.Exec(ctx, q, cutoff)
				if err != nil {
					log.Warnf("retention: %s", err.Error())
					break
				}
				if tag.RowsAffected() < 20000 {
					break
				}
			}
		}
		if _, err := s.pool.Exec(ctx, "DELETE FROM sources WHERE last_seen < $1", cutoff); err != nil {
			log.Warnf("retention: %s", err.Error())
		}
	}
	run()
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}

// pgxBatchResult drains a batch result set, returning the first error.
func drain(br pgx.BatchResults, n int) error {
	defer br.Close()
	for i := 0; i < n; i++ {
		if _, err := br.Exec(); err != nil {
			return err
		}
	}
	return nil
}
