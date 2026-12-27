package HTTP

import (
	"context"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/pkg/plugin"
	"github.com/stretchr/testify/assert"
)

// fakeHistoryPlugin records the History it receives on each invocation so we
// can assert that the HTTP strategy threads per-client conversation history
// into command plugins.
type fakeHistoryPlugin struct {
	mu        sync.Mutex
	histories [][]plugin.Message
}

func (f *fakeHistoryPlugin) Metadata() plugin.Metadata {
	return plugin.Metadata{Name: "fake-history-plugin"}
}

func (f *fakeHistoryPlugin) Execute(_ context.Context, req plugin.CommandRequest) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.histories = append(f.histories, req.History)
	return "fake output", nil
}

var (
	fakeHistoryInstance = &fakeHistoryPlugin{}
	fakeHistoryOnce     sync.Once
)

func TestBuildHTTPResponse_RecordsAndPassesHistory(t *testing.T) {
	fakeHistoryOnce.Do(func() { plugin.Register(fakeHistoryInstance) })

	servConf := parser.EdgeviewServiceConfiguration{
		Description: "test",
		Address:     ":8080",
		MaxHistory:  20,
	}
	cmd := parser.Command{Plugin: "fake-history-plugin"}

	req1 := httptest.NewRequest("GET", "http://localhost/a", nil)
	req2 := httptest.NewRequest("GET", "http://localhost/b", nil)

	tr := &mockTracer{}
	_, err1 := buildHTTPResponse(servConf, tr, cmd, req1)
	assert.NoError(t, err1)
	_, err2 := buildHTTPResponse(servConf, tr, cmd, req2)
	assert.NoError(t, err2)

	fakeHistoryInstance.mu.Lock()
	defer fakeHistoryInstance.mu.Unlock()

	assert.Len(t, fakeHistoryInstance.histories, 2)
	assert.Empty(t, fakeHistoryInstance.histories[0], "first request must have no prior history")

	second := fakeHistoryInstance.histories[1]
	assert.Len(t, second, 2, "second request must receive the first exchange as history")
	if len(second) == 2 {
		assert.Equal(t, "user", second[0].Role)
		assert.Equal(t, "assistant", second[1].Role)
	}
}
