package builder

import (
	"context"
	"errors"

	"github.com/edgeview/edgeview/v3/internal/insight"
	"github.com/edgeview/edgeview/v3/internal/store"
	"github.com/edgeview/edgeview/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
)

// memoryEvents bounds the in-memory fallback repository.
const memoryEvents = 20000

// setupAnalytics chooses the dashboard's read model and starts persisting
// events: PostgreSQL when core.database is enabled (it then records every
// event whether or not the dashboard is on), otherwise an in-memory repository
// when the dashboard is enabled. The database being down at start is not
// fatal; the store keeps retrying in the background.
func (b *Builder) setupAnalytics() error {
	core := b.edgeviewCoreConfigurations.Core
	if core.Database.Enabled {
		if core.Database.DSN == "" {
			return errors.New("database enabled but DSN is empty (set EDGEVIEW_DATABASE_DSN)")
		}
		st, err := store.Open(store.Config{DSN: core.Database.DSN, RetentionDays: core.Database.RetentionDays})
		if err != nil {
			return err
		}
		b.store = st
		b.repo = st
		st.Attach()
		ctx, cancel := context.WithCancel(context.Background())
		b.stopBackfill = cancel
		go st.Backfill(ctx, core.Logging.LogsPath, logKeepFiles)
		return nil
	}
	if core.Dashboard.Enabled {
		mem := insight.NewMemory(memoryEvents)
		mem.Attach()
		b.memory = mem
		b.repo = mem
		log.Info("Analytics in memory mode: configure core.database for persistent history")
	}
	return nil
}

// feedMemory is the history-replay hook that fills the in-memory repository.
func (b *Builder) feedMemory() (func(tracer.Event), func(tracer.Exchange)) {
	if b.memory == nil {
		return nil, nil
	}
	return func(e tracer.Event) {
			b.memory.AddEvent(e)
			if x, ok := tracer.ExchangeFromEvent(e); ok {
				b.memory.AddExchange(x)
			}
		},
		b.memory.AddExchange
}

func (b *Builder) closeAnalytics() {
	if b.stopBackfill != nil {
		b.stopBackfill()
	}
	if b.store != nil {
		b.store.Close()
	}
}
