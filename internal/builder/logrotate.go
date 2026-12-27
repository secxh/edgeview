package builder

import (
	"fmt"
	"io"
	"os"
	"sync"
)

// The honeypot logs one JSON line per hit and is exposed to the whole Internet,
// so an unbounded log file is a way for visitors to slowly fill the host's disk.
// rotatingWriter caps it: when the file would exceed maxBytes it is copied to
// "<path>.1" (older copies shift up, the oldest is dropped) and truncated in
// place. Truncating in place keeps the original *os.File valid, so it works with
// the O_APPEND handle the builder owns. Disk use is bounded by
// maxBytes * (keep + 1).
const (
	logMaxBytes  = 50 << 20
	logKeepFiles = 3
)

type rotatingWriter struct {
	mu       sync.Mutex
	f        *os.File
	path     string
	size     int64
	maxBytes int64
	keep     int
}

func newRotatingWriter(f *os.File, maxBytes int64, keep int) *rotatingWriter {
	var size int64
	if st, err := f.Stat(); err == nil {
		size = st.Size()
	}
	return &rotatingWriter{f: f, path: f.Name(), size: size, maxBytes: maxBytes, keep: keep}
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.maxBytes > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotate(); err != nil {
			// Never lose the process over a log problem, but never grow either:
			// drop the file contents as a last resort.
			_ = w.f.Truncate(0)
			w.size = 0
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingWriter) rotate() error {
	if w.keep > 0 {
		_ = os.Remove(fmt.Sprintf("%s.%d", w.path, w.keep))
		for i := w.keep - 1; i >= 1; i-- {
			_ = os.Rename(fmt.Sprintf("%s.%d", w.path, i), fmt.Sprintf("%s.%d", w.path, i+1))
		}
		src, err := os.Open(w.path)
		if err != nil {
			return err
		}
		defer src.Close()
		dst, err := os.OpenFile(w.path+".1", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
		if err != nil {
			return err
		}
		if _, err := io.Copy(dst, src); err != nil {
			dst.Close()
			return err
		}
		if err := dst.Close(); err != nil {
			return err
		}
	}
	if err := w.f.Truncate(0); err != nil {
		return err
	}
	w.size = 0
	return nil
}
