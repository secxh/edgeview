package builder

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRotatingWriterBoundsDiskUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "edgeview.log")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o640)
	require.NoError(t, err)
	defer f.Close()

	w := newRotatingWriter(f, 100, 2)
	line := strings.Repeat("x", 39) + "\n" // 40 bytes
	for i := 0; i < 50; i++ {
		_, err := w.Write([]byte(line))
		require.NoError(t, err)
	}

	total := int64(0)
	entries, _ := os.ReadDir(filepath.Dir(path))
	for _, e := range entries {
		st, _ := e.Info()
		total += st.Size()
	}
	assert.LessOrEqual(t, total, int64(100*3), "disk use must stay within maxBytes*(keep+1)")
	assert.FileExists(t, path+".1")
	assert.FileExists(t, path+".2")
	assert.NoFileExists(t, path+".3")

	st, _ := f.Stat()
	assert.LessOrEqual(t, st.Size(), int64(100))
}
