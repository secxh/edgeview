package cli

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/edgeview/edgeview/v3/internal/builder"
	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/spf13/cobra"
)

var (
	runMemLimitMiB int
)

var runCmd = &cobra.Command{
	Use:   "run",
	Short: "Start the honeypot services",
	Long:  "Start all honeypot services defined in the configuration directory.",
	RunE:  runEdgeview,
}

func init() {
	runCmd.Flags().IntVarP(&runMemLimitMiB, "mem-limit-mib", "m", 100, "Memory limit in MiB (-1 to disable)")
}

func runEdgeview(cmd *cobra.Command, _ []string) error {
	if runMemLimitMiB > 0 {
		debug.SetMemoryLimit(int64(runMemLimitMiB) * 1024 * 1024)
	}

	p := parser.Init(rootConfCore, rootConfServices)

	coreConfigurations, err := p.ReadConfigurationsCore()
	if err != nil {
		return fmt.Errorf("reading core config: %w", err)
	}

	edgeviewServicesConfiguration, err := p.ReadConfigurationsServices()
	if err != nil {
		return fmt.Errorf("reading services config: %w", err)
	}

	if len(edgeviewServicesConfiguration) == 0 && !coreConfigurations.Core.EdgeviewCloud.Enabled {
		return errors.New("no services configured: provide a services directory, set EDGEVIEW_SERVICES_CONFIG, or enable edgeview-cloud")
	}

	if validationErr := validateRuntimeConfiguration(coreConfigurations, edgeviewServicesConfiguration); validationErr != nil {
		return validationErr
	}

	edgeviewBuilder := builder.NewBuilder()
	director := builder.NewDirector(edgeviewBuilder)

	edgeviewBuilder, err = director.BuildEdgeview(coreConfigurations, edgeviewServicesConfiguration)
	if err != nil {
		return fmt.Errorf("building edgeview: %w", err)
	}

	if err = edgeviewBuilder.Run(); err != nil {
		return fmt.Errorf("starting services: %w", err)
	}
	defer edgeviewBuilder.Close()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	sig := <-quit
	fmt.Fprintf(cmd.OutOrStdout(), "\nReceived signal %s, shutting down...\n", sig)

	return nil
}

func validateRuntimeConfiguration(core *parser.EdgeviewCoreConfigurations, services []parser.EdgeviewServiceConfiguration) error {
	serviceResult := parser.Validate(services, nil)
	coreResult := parser.ValidateCore(core, rootConfCore)
	if serviceResult.TotalErrors == 0 && coreResult.TotalErrors == 0 {
		return nil
	}
	return fmt.Errorf("runtime configuration validation failed: %d service error(s), %d core error(s)", serviceResult.TotalErrors, coreResult.TotalErrors)
}
