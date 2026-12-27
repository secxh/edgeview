package cli

import (
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

const logo = "edgeview"

var (
	rootConfCore     string
	rootConfServices string
	rootLogLevel     string
)

var rootCmd = &cobra.Command{
	Use:          "edgeview",
	Short:        "Emulated network services with traffic observability",
	Long:         logo + " — emulated network services with traffic observability.",
	SilenceUsage: true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		level, err := log.ParseLevel(rootLogLevel)
		if err != nil {
			return err
		}
		log.SetLevel(level)
		return nil
	},
}

// Execute is the entrypoint called by main.
func Execute() error {
	return rootCmd.Execute()
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&rootConfCore, "conf-core", "c", "./configurations/edgeview.yaml", "Path to core configuration file")
	rootCmd.PersistentFlags().StringVarP(&rootConfServices, "conf-services", "s", "./configurations/services/", "Path to services configuration directory")
	rootCmd.PersistentFlags().StringVarP(&rootLogLevel, "log-level", "l", "info", "Set log level (debug, info, warn, error, fatal, panic)")

	rootCmd.AddCommand(runCmd)
	rootCmd.AddCommand(validateCmd)
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(pluginCmd)
}
