package builder

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/edgeview/edgeview/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
)

// loadHistory replays the persisted JSON event log (rotated files oldest first,
// then the live file) so the dashboard still shows earlier hits after a restart.
// Session profiles are rebuilt from every logged event; only the newest `keep`
// events are retained for the dashboard list. It returns the number of events
// replayed. Unreadable or malformed lines are skipped.
func loadHistory(path string, keep int) (int, error) {
	return loadHistoryInto(path, keep, nil, nil)
}

// loadHistoryInto is loadHistory that also hands every replayed event and
// exchange to the given hooks (used to refill the in-memory repository).
func loadHistoryInto(path string, keep int, onEvent func(tracer.Event), onExchange func(tracer.Exchange)) (int, error) {
	if path == "" || keep <= 0 {
		return 0, nil
	}
	files := tracer.LogFiles(path, logKeepFiles)

	recent := make([]tracer.Event, 0, keep)
	total := 0
	for _, name := range files {
		n, err := tracer.ReplayLogFile(name, func(e tracer.Event) {
			e = tracer.RestoreProfiled(e)
			if onEvent != nil {
				onEvent(e)
			}
			recent = append(recent, e)
			// Trim lazily so we do not shift the slice on every event.
			if len(recent) >= 2*keep {
				recent = append(recent[:0], recent[len(recent)-keep:]...)
			}
		}, func(x tracer.Exchange) {
			tracer.RestoreExchange(x)
			if onExchange != nil {
				onExchange(x)
			}
		})
		total += n
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return total, fmt.Errorf("reading %s: %w", name, err)
		}
	}
	if len(recent) > keep {
		recent = recent[len(recent)-keep:]
	}
	tracer.RestoreRecent(recent)
	return total, nil
}

// restoreDashboardHistory is called once the tracer exists and before any
// service can emit events. It also applies the configured buffer size, which
// cannot be done earlier because the tracer is created with the services.
func (b *Builder) restoreDashboardHistory() {
	cfg := b.edgeviewCoreConfigurations.Core
	if !cfg.Dashboard.Enabled {
		return
	}
	if cfg.Dashboard.MaxEvents > 0 {
		tracer.BoundRecentEvents(cfg.Dashboard.MaxEvents)
	}
	// The hit-IP registry lives next to the log file so it shares its volume.
	if cfg.Logging.LogsPath != "" {
		b.stopIPStore = tracer.StartIPPersistence(
			filepath.Join(filepath.Dir(cfg.Logging.LogsPath), "edgeview-ips.json"), 30*time.Second)
	}
	onEv, onEx := b.feedMemory()
	n, err := loadHistoryInto(cfg.Logging.LogsPath, tracer.RecentCapacity(), onEv, onEx)
	if err != nil {
		log.Warnf("Dashboard history restore incomplete: %s", err.Error())
	}
	if n > 0 {
		log.Infof("Dashboard history restored from %s: %d events", cfg.Logging.LogsPath, n)
	}
}
