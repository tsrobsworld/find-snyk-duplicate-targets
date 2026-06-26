package cli

import (
	"github.com/spf13/cobra"
	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/config"
	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/discover"
	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/httpx"
)

func newDiscoverCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "discover",
		Short: "Find duplicate targets across two SCM integrations",
		RunE:  runDiscover,
	}

	cmd.Flags().String("snyk-group-id", "", "Snyk group ID (required unless --org-id is set)")
	cmd.Flags().StringArray("org-id", nil, "Limit to specific Snyk org IDs (repeatable)")
	cmd.Flags().String("snyk-tenant", config.DefaultSnykTenant, "Snyk API host or region code")
	cmd.Flags().String("snyk-api-version", config.DefaultSnykAPIVersion, "Snyk REST API version")
	cmd.Flags().String("remove-integration", "", "Integration type whose duplicate targets will be deleted (e.g. github)")
	cmd.Flags().String("keep-integration", "", "Integration type whose targets are kept (e.g. github-enterprise)")
	cmd.Flags().String("output", "report.json", "Report output path")

	return cmd
}

func runDiscover(cmd *cobra.Command, _ []string) error {
	cfg, err := config.LoadDiscover(cmd)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	httpClient := httpx.NewClient(httpx.NewLimiter(60, 5))
	snykClient, err := newSnykClient(cfg.SnykTenant, cfg.SnykAPIVersion, cfg.SnykAuth, httpClient)
	if err != nil {
		return err
	}

	return discover.Run(cmd.Context(), discover.Options{
		Config: cfg,
		Snyk:   snykClient,
		Stderr: cmd.ErrOrStderr(),
	})
}
