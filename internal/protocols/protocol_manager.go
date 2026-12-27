// Package protocols is responsible for managing the different protocols
package protocols

import (
	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/tracer"
)

// ServiceStrategy is the common interface that each protocol honeypot implements
type ServiceStrategy interface {
	Init(edgeviewServiceConfiguration parser.EdgeviewServiceConfiguration, tracer tracer.Tracer) error
}

type ProtocolManager struct {
	strategy ServiceStrategy
	tracer   tracer.Tracer
}

// InitProtocolManager is the method that initializes the protocol manager, receving the concrete tracer and the concrete service
func InitProtocolManager(tracerStrategy tracer.Strategy, serviceStrategy ServiceStrategy) *ProtocolManager {
	return &ProtocolManager{
		tracer:   tracer.GetInstance(tracerStrategy),
		strategy: serviceStrategy,
	}
}

func (pm *ProtocolManager) SetProtocolStrategy(strategy ServiceStrategy) {
	pm.strategy = strategy
}

// InitService is the method that initializes the honeypot
func (pm *ProtocolManager) InitService(edgeviewServiceConfiguration parser.EdgeviewServiceConfiguration) error {
	return pm.strategy.Init(edgeviewServiceConfiguration, pm.tracer)
}
