package tracer

import (
	"strconv"
	"testing"
	"time"
)

func TestRecentEventsNewestFirst(t *testing.T) {
	tr := GetInstance(func(event Event) {})
	tr.SetMaxEvents(100)

	marker := "newest-first-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	tr.TraceEvent(Event{Command: marker + "-1"})
	tr.TraceEvent(Event{Command: marker + "-2"})
	tr.TraceEvent(Event{Command: marker + "-3"})

	events := tr.RecentEvents()
	if len(events) < 3 {
		t.Fatalf("expected at least 3 events, got %d", len(events))
	}
	// Newest must be first.
	if events[0].Command != marker+"-3" {
		t.Fatalf("events[0].Command = %q, want %q", events[0].Command, marker+"-3")
	}
	// Oldest of the three is last among the marker events.
	lastMarker := ""
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Command == marker+"-1" {
			lastMarker = events[i].Command
			break
		}
	}
	if lastMarker != marker+"-1" {
		t.Fatalf("oldest marker event not found as expected, got %q", lastMarker)
	}
}

func TestSetMaxEventsBounds(t *testing.T) {
	tr := GetInstance(func(event Event) {})
	tr.SetMaxEvents(2)

	marker := "bound-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	for i := 0; i < 5; i++ {
		tr.TraceEvent(Event{Command: marker})
	}

	// No more than maxEvents of the marker events can remain buffered.
	count := 0
	for _, e := range tr.RecentEvents() {
		if e.Command == marker {
			count++
		}
	}
	if count > 2 {
		t.Fatalf("buffered %d marker events, want <= 2", count)
	}

	// Restore a generous bound so later tests are unaffected.
	tr.SetMaxEvents(100)
}

func TestSnapshotEventsFallback(t *testing.T) {
	// SnapshotEvents must never panic and must return a []Event (possibly nil
	// only before initialization; after GetInstance it returns a slice).
	events := SnapshotEvents()
	if events == nil && singleton != nil {
		t.Fatalf("SnapshotEvents returned nil although tracer is initialized")
	}
}

func TestBoundRecentEventsIgnoresNonPositive(t *testing.T) {
	tr := GetInstance(func(event Event) {})
	tr.SetMaxEvents(10)
	before := tr.maxEvents

	// Non-positive values are ignored.
	tr.SetMaxEvents(0)
	tr.SetMaxEvents(-5)
	BoundRecentEvents(0)
	BoundRecentEvents(-1)

	if tr.maxEvents != before {
		t.Fatalf("maxEvents changed to %d, want unchanged %d", tr.maxEvents, before)
	}
}
