package stall

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestDuration(t *testing.T) {
	assert.Equal(t, time.Duration(0), Duration(0, 0))
	assert.Equal(t, 250*time.Millisecond, Duration(250, 0))
	assert.Equal(t, time.Duration(0), Duration(-5, 0))
	assert.Equal(t, Max, Duration(10*60*1000, 0), "clamped")

	for i := 0; i < 200; i++ {
		d := Duration(100, 50)
		assert.GreaterOrEqual(t, d, 100*time.Millisecond)
		assert.LessOrEqual(t, d, 150*time.Millisecond)
	}
}

func TestSleep(t *testing.T) {
	assert.True(t, Sleep(context.Background(), 0))

	start := time.Now()
	assert.True(t, Sleep(context.Background(), 40*time.Millisecond))
	assert.GreaterOrEqual(t, time.Since(start), 40*time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	start = time.Now()
	assert.False(t, Sleep(ctx, 5*time.Second))
	assert.Less(t, time.Since(start), time.Second, "returns as soon as the client goes away")
}
