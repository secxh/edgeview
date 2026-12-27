package builder

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"

	"github.com/edgeview/edgeview/v3/internal/protocols/strategies/MCP"
	"github.com/edgeview/edgeview/v3/internal/protocols/strategies/TELNET"

	"github.com/edgeview/edgeview/v3/internal/dashboard"
	"github.com/edgeview/edgeview/v3/internal/insight"
	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/plugins"
	"github.com/edgeview/edgeview/v3/internal/protocols"
	"github.com/edgeview/edgeview/v3/internal/protocols/strategies/HTTP"
	"github.com/edgeview/edgeview/v3/internal/protocols/strategies/SSH"
	"github.com/edgeview/edgeview/v3/internal/protocols/strategies/TCP"
	"github.com/edgeview/edgeview/v3/internal/store"
	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/edgeview/edgeview/v3/pkg/plugin"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	amqp "github.com/rabbitmq/amqp091-go"
	log "github.com/sirupsen/logrus"
)

const RabbitmqQueueName = "event"

type Builder struct {
	edgeviewServicesConfiguration []parser.EdgeviewServiceConfiguration
	edgeviewCoreConfigurations    *parser.EdgeviewCoreConfigurations
	traceStrategy                 tracer.Strategy
	rabbitMQChannel               *amqp.Channel
	rabbitMQConnection            *amqp.Connection
	logsFile                      *os.File
	startedServices               []plugin.ServicePlugin
	servicesCancel                context.CancelFunc
	prometheusServer              *http.Server
	dashboardServer               *dashboard.Server
	stopIPStore                   func()
	store                         *store.Store
	memory                        *insight.Memory
	repo                          insight.Repository
	stopBackfill                  context.CancelFunc
}

func (b *Builder) setTraceStrategy(traceStrategy tracer.Strategy) {
	b.traceStrategy = traceStrategy
}

func (b *Builder) buildLogger(configurations parser.Logging) error {
	output := io.Writer(os.Stdout)

	if configurations.LogsPath != "" {
		logsFile, err := os.OpenFile(configurations.LogsPath, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o640)
		if err != nil {
			return err
		}
		output = io.MultiWriter(os.Stdout, newRotatingWriter(logsFile, logMaxBytes, logKeepFiles))
		b.logsFile = logsFile
	}

	log.SetOutput(output)

	log.SetFormatter(&log.JSONFormatter{
		DisableTimestamp: configurations.LogDisableTimestamp,
	})
	log.SetReportCaller(configurations.DebugReportCaller)
	if configurations.Debug {
		log.SetLevel(log.DebugLevel)
	} else {
		log.SetLevel(log.InfoLevel)
	}
	return nil
}

func (b *Builder) buildRabbitMQ(rabbitMQURI string) error {
	rabbitMQConnection, err := amqp.Dial(rabbitMQURI)
	if err != nil {
		return err
	}

	b.rabbitMQChannel, err = rabbitMQConnection.Channel()
	if err != nil {
		return err
	}

	//creates a queue if it doesn't already exist, or ensures that an existing queue matches the same parameters.
	if _, err = b.rabbitMQChannel.QueueDeclare(RabbitmqQueueName, false, false, false, false, nil); err != nil {
		return err
	}

	b.rabbitMQConnection = rabbitMQConnection
	return nil
}

func (b *Builder) Close() error {
	if b.prometheusServer != nil {
		if err := b.prometheusServer.Close(); err != nil {
			return err
		}
	}
	if b.dashboardServer != nil {
		if err := b.dashboardServer.Close(); err != nil {
			return err
		}
	}

	if b.stopIPStore != nil {
		b.stopIPStore()
	}
	b.closeAnalytics()

	// Stop background service plugins first so their goroutines drain before
	// other teardown.
	if b.servicesCancel != nil {
		b.servicesCancel()
	}
	for _, svc := range b.startedServices {
		svc.Stop()
	}

	// Close log file if it was opened
	if b.logsFile != nil {
		if err := b.logsFile.Close(); err != nil {
			return err
		}
	}

	// Close RabbitMQ connections
	if b.rabbitMQConnection != nil {
		if err := b.rabbitMQChannel.Close(); err != nil {
			return err
		}
		if err := b.rabbitMQConnection.Close(); err != nil {
			return err
		}
	}
	return nil
}

func (b *Builder) Run() error {
	fmt.Println("edgeview service runtime")
	if err := b.startPrometheus(); err != nil {
		return err
	}
	if err := b.setupAnalytics(); err != nil {
		return err
	}
	if err := b.startDashboard(); err != nil {
		return err
	}

	// Start registered background service plugins.
	svcCtx, cancel := context.WithCancel(context.Background())
	b.servicesCancel = cancel
	for _, svc := range plugin.Services() {
		if err := svc.Start(svcCtx); err != nil {
			log.Errorf("Error starting service plugin %q, continuing without it: %s",
				svc.Metadata().Name, err.Error())
			continue
		}
		b.startedServices = append(b.startedServices, svc)
	}

	// Init Protocol strategies
	secureShellStrategy := &SSH.SSHStrategy{}
	hypertextTransferProtocolStrategy := &HTTP.HTTPStrategy{}
	transmissionControlProtocolStrategy := &TCP.TCPStrategy{}
	modelContextProtocolStrategy := &MCP.MCPStrategy{}
	telnetStrategy := &TELNET.TelnetStrategy{}

	// Init Tracer strategies, and set the trace strategy default HTTP
	protocolManager := protocols.InitProtocolManager(b.traceStrategy, hypertextTransferProtocolStrategy)

	// The tracer now exists: apply the dashboard buffer size and replay the
	// persisted event log before any service can emit events.
	b.restoreDashboardHistory()

	if b.edgeviewCoreConfigurations.Core.EdgeviewCloud.Enabled {
		conf := b.edgeviewCoreConfigurations.Core.EdgeviewCloud

		edgeviewCloud := plugins.InitEdgeviewCloud(conf.URI, conf.AuthToken, true)

		if honeypotsConfiguration, _, err := edgeviewCloud.GetHoneypotsConfigurations(); err != nil {
			return err
		} else {
			if len(honeypotsConfiguration) == 0 {
				return errors.New("no honeypots configuration found")
			}
			b.edgeviewServicesConfiguration = honeypotsConfiguration
		}
	}

	for _, edgeviewServiceConfiguration := range b.edgeviewServicesConfiguration {
		switch edgeviewServiceConfiguration.Protocol {
		case "http":
			protocolManager.SetProtocolStrategy(hypertextTransferProtocolStrategy)
		case "ssh":
			protocolManager.SetProtocolStrategy(secureShellStrategy)
		case "tcp":
			protocolManager.SetProtocolStrategy(transmissionControlProtocolStrategy)
		case "mcp":
			protocolManager.SetProtocolStrategy(modelContextProtocolStrategy)
		case "telnet":
			protocolManager.SetProtocolStrategy(telnetStrategy)
		default:
			log.Fatalf("protocol %s not managed", edgeviewServiceConfiguration.Protocol)
		}

		if err := protocolManager.InitService(edgeviewServiceConfiguration); err != nil {
			return fmt.Errorf("error during init protocol: %s, %s", edgeviewServiceConfiguration.Protocol, err.Error())
		}
	}

	return nil
}

func (b *Builder) startPrometheus() error {
	config := b.edgeviewCoreConfigurations.Core.Prometheus
	if !config.Enabled {
		return nil
	}

	mux := http.NewServeMux()
	mux.Handle(config.Path, promhttp.Handler())
	listener, err := net.Listen("tcp", config.Port)
	if err != nil {
		return fmt.Errorf("error init Prometheus: %w", err)
	}

	server := &http.Server{Addr: listener.Addr().String(), Handler: mux}
	b.prometheusServer = server
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorf("Error serving Prometheus: %s", err.Error())
		}
	}()
	return nil
}

func (b *Builder) startDashboard() error {
	config := b.edgeviewCoreConfigurations.Core.Dashboard
	if !config.Enabled {
		return nil
	}
	if config.Address == "" {
		return errors.New("dashboard enabled but address is empty")
	}
	if config.Username == "" || config.Password == "" {
		return errors.New("dashboard enabled but username or password is empty")
	}

	server, err := dashboard.New(config)
	if err != nil {
		return err
	}
	if b.repo != nil {
		server.SetRepository(b.repo, dashboard.Meta{RetentionDays: b.edgeviewCoreConfigurations.Core.Database.RetentionDays})
	}
	b.dashboardServer = server
	return server.Start()
}

func (b *Builder) build() *Builder {
	return &Builder{
		edgeviewServicesConfiguration: b.edgeviewServicesConfiguration,
		traceStrategy:                 b.traceStrategy,
		edgeviewCoreConfigurations:    b.edgeviewCoreConfigurations,
	}
}

func NewBuilder() *Builder {
	return &Builder{}
}
