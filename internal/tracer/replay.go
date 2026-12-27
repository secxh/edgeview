package tracer

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// maxReplayLine skips pathological log lines instead of buffering them.
const maxReplayLine = 8 << 20

var (
	eventMarker    = []byte(`New Event`)
	exchangeMarker = []byte(`New Exchange`)
	dockerLogKey   = []byte(`"log"`)
)

// LogFiles lists a log file and its rotated backups (path.1 … path.keep),
// oldest first.
func LogFiles(path string, keep int) []string {
	files := make([]string, 0, keep+1)
	for i := keep; i >= 1; i-- {
		files = append(files, fmt.Sprintf("%s.%d", path, i))
	}
	return append(files, path)
}

// AllLogFiles discovers every historical log file inside filepath.Dir(path)
// (including subdirectories such as logs/history/), ordered oldest first and
// ending with the live path itself. It includes arbitrary numbered rotations
// (path.4, path.5, ...), .gz archives, .jsonl logs, and Docker json-file logs,
// while skipping hidden files and non-log state JSON files.
func AllLogFiles(path string) []string {
	if path == "" {
		return nil
	}
	cleanLive := filepath.Clean(path)
	dir := filepath.Dir(cleanLive)
	liveBase := filepath.Base(cleanLive)

	type extraFile struct {
		path    string
		modTime time.Time
	}
	type rotFile struct {
		path string
		num  int
	}
	var extras []extraFile
	var rots []rotFile
	hasLive := false

	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if p != dir && strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(name, ".") || !d.Type().IsRegular() {
			return nil
		}
		cp := filepath.Clean(p)
		if cp == cleanLive {
			hasLive = true
			return nil
		}
		if filepath.Dir(cp) == dir {
			if n, ok := rotationNumber(name, liveBase); ok {
				rots = append(rots, rotFile{path: cp, num: n})
				return nil
			}
		}
		if !isLogFilename(name) {
			return nil
		}
		var mt time.Time
		if info, ierr := d.Info(); ierr == nil {
			mt = info.ModTime()
		}
		extras = append(extras, extraFile{path: cp, modTime: mt})
		return nil
	})

	sort.Slice(extras, func(i, j int) bool {
		if !extras[i].modTime.Equal(extras[j].modTime) {
			return extras[i].modTime.Before(extras[j].modTime)
		}
		return extras[i].path < extras[j].path
	})
	sort.Slice(rots, func(i, j int) bool {
		if rots[i].num != rots[j].num {
			return rots[i].num > rots[j].num
		}
		return rots[i].path < rots[j].path
	})

	out := make([]string, 0, len(extras)+len(rots)+1)
	for _, f := range extras {
		out = append(out, f.path)
	}
	for _, f := range rots {
		out = append(out, f.path)
	}
	if hasLive {
		out = append(out, cleanLive)
	}
	return out
}

func rotationNumber(name, liveBase string) (int, bool) {
	prefix := liveBase + "."
	if !strings.HasPrefix(name, prefix) {
		return 0, false
	}
	rest := strings.TrimPrefix(name, prefix)
	rest = strings.TrimSuffix(rest, ".gz")
	n, err := strconv.Atoi(rest)
	if err != nil || n < 1 {
		return 0, false
	}
	return n, true
}

func isLogFilename(name string) bool {
	low := strings.ToLower(name)
	if low == "edgeview-ips.json" || (strings.HasSuffix(low, ".json") && !strings.HasSuffix(low, "-json.log")) {
		return false
	}
	base := strings.TrimSuffix(low, ".gz")
	switch {
	case strings.HasSuffix(base, ".log"),
		strings.HasSuffix(base, ".jsonl"),
		strings.Contains(base, ".log."),
		strings.Contains(base, ".jsonl."),
		base == "logs",
		base == "logs.pending-import":
		return true
	default:
		return false
	}
}

// ReplayLogFile streams the events and exchanges recorded in one JSON log file
// in order (plain text or .gz, direct logrus JSON or Docker json-file wrapper).
// Unreadable or malformed lines are skipped. Either callback may be nil. It
// returns the number of events replayed.
func ReplayLogFile(name string, onEvent func(Event), onExchange func(Exchange)) (int, error) {
	f, err := os.Open(name)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	var src io.Reader = f
	if strings.HasSuffix(strings.ToLower(name), ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return 0, err
		}
		defer gz.Close()
		src = gz
	}

	r := bufio.NewReaderSize(src, 1<<20)
	count := 0
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 && len(line) <= maxReplayLine {
			count += replayLine(line, "", onEvent, onExchange)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return count, nil
			}
			return count, err
		}
	}
}

func replayLine(line []byte, outerTime string, onEvent func(Event), onExchange func(Exchange)) int {
	hasEv := onEvent != nil && bytes.Contains(line, eventMarker)
	hasEx := onExchange != nil && bytes.Contains(line, exchangeMarker)
	if !hasEv && !hasEx {
		return 0
	}

	if hasEv {
		var rec struct {
			Msg   string `json:"msg"`
			Time  string `json:"time"`
			Event Event  `json:"event"`
		}
		if json.Unmarshal(line, &rec) == nil && rec.Msg == "New Event" {
			if rec.Event.DateTime == "" {
				if rec.Time != "" {
					rec.Event.DateTime = rec.Time
				} else if outerTime != "" {
					rec.Event.DateTime = outerTime
				}
			}
			if rec.Event.DateTime != "" {
				onEvent(rec.Event)
				return 1
			}
			return 0
		}
	}
	if hasEx {
		var rec struct {
			Msg      string   `json:"msg"`
			Time     string   `json:"time"`
			Exchange Exchange `json:"exchange"`
		}
		if json.Unmarshal(line, &rec) == nil && rec.Msg == "New Exchange" && rec.Exchange.EventID != "" {
			if rec.Exchange.Time == "" {
				if rec.Time != "" {
					rec.Exchange.Time = rec.Time
				} else if outerTime != "" {
					rec.Exchange.Time = outerTime
				}
			}
			onExchange(rec.Exchange)
			return 0
		}
	}

	// Support Docker json-file driver logs: {"log":"{...}\n","stream":"stdout","time":"..."}
	if outerTime == "" && bytes.Contains(line, dockerLogKey) {
		var dock struct {
			Log  string `json:"log"`
			Time string `json:"time"`
		}
		if json.Unmarshal(line, &dock) == nil && dock.Log != "" {
			return replayLine([]byte(dock.Log), dock.Time, onEvent, onExchange)
		}
	}
	return 0
}
