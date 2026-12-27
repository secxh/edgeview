package tracer

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestPreviewCutsOnRuneBoundary(t *testing.T) {
	if p, cut := Preview("short"); cut || p != "short" {
		t.Fatalf("short body must be kept whole: %q %v", p, cut)
	}
	body := strings.Repeat("汉", MaxPreviewBytes) // 3 bytes per rune
	p, cut := Preview(body)
	if !cut || len(p) > MaxPreviewBytes || !utf8.ValidString(p) {
		t.Fatalf("preview len=%d cut=%v valid=%v", len(p), cut, utf8.ValidString(p))
	}
}

func TestModelTraceSnapshot(t *testing.T) {
	var nilTrace *ModelTrace
	nilTrace.Record("ollama", "m", ModelOK, 1, 1, time.Second) // must not panic
	if nilTrace.Facts().Outcome != "" {
		t.Fatal("nil trace must report nothing")
	}

	_, tr := WithModelTrace(t.Context())
	tr.Record("ollama", "llama3.2:1b", ModelOK, 120, 80, 1500*time.Millisecond)
	tr.Record("ollama", "llama3.2:1b", ModelOK, 30, 2, 500*time.Millisecond) // guardrail call
	f := tr.Facts()
	if f.Outcome != ModelOK || f.Calls != 2 || f.PromptTokens != 150 || f.CompletionTokens != 82 || f.Ms != 2000 {
		t.Fatalf("facts: %+v", f)
	}
	tr.Mark(ModelFallback)
	if tr.Facts().Outcome != ModelFallback || tr.Facts().Calls != 2 {
		t.Fatalf("mark must keep call counts: %+v", tr.Facts())
	}

	md := PutHeld(PutModelFacts(WithSession(nil, "sess-1"), tr.Facts()), 90)
	got := ModelFactsFrom(md)
	if md["session_id"] != "sess-1" || md["held_ms"] != "90" || got.Outcome != ModelFallback || got.Calls != 2 || got.PromptTokens != 150 {
		t.Fatalf("metadata round trip: %v %+v", md, got)
	}
}
