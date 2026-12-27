package builder

import (
	"testing"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewDirector(t *testing.T) {
	b := NewBuilder()
	d := NewDirector(b)

	assert.Same(t, b, d.builder)
}

func TestBuildEdgeview_Standard(t *testing.T) {
	b := NewBuilder()
	d := NewDirector(b)

	result, err := d.BuildEdgeview(&parser.EdgeviewCoreConfigurations{}, nil)

	require.NoError(t, err)
	require.NotNil(t, result)
	assert.NotNil(t, result.traceStrategy)
}

func TestBuildEdgeview_StoresServicesConfig(t *testing.T) {
	b := NewBuilder()
	d := NewDirector(b)

	services := []parser.EdgeviewServiceConfiguration{
		{Address: "0.0.0.0:2222", Protocol: "ssh"},
		{Address: "0.0.0.0:8080", Protocol: "http"},
	}

	result, err := d.BuildEdgeview(&parser.EdgeviewCoreConfigurations{}, services)
	require.NoError(t, err)
	assert.Equal(t, services, result.edgeviewServicesConfiguration)
}

func TestBuildEdgeview_EdgeviewCloud(t *testing.T) {
	b := NewBuilder()
	d := NewDirector(b)

	coreConfig := &parser.EdgeviewCoreConfigurations{}
	coreConfig.Core.EdgeviewCloud.Enabled = true
	coreConfig.Core.EdgeviewCloud.URI = "http://localhost:8080"
	coreConfig.Core.EdgeviewCloud.AuthToken = "token"

	result, err := d.BuildEdgeview(coreConfig, nil)

	require.NoError(t, err)
	assert.NotNil(t, result.traceStrategy)

	// Verify the strategy is callable without panicking.
	d.edgeviewCloudStrategy(tracer.Event{})
}

func TestStandardOutStrategy(t *testing.T) {
	d := NewDirector(NewBuilder())

	// Verify the strategy handles a complete event without panicking.
	d.standardOutStrategy(tracer.Event{
		Protocol: "SSH",
		Status:   "Stateless",
		ID:       "test-id",
		User:     "root",
		Password: "secret",
	})
}

// Cannot easily test RabbitMQ connection in unit tests without a mock
