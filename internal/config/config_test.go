package config_test

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/config"
)

func TestApplyValidate_requiresAction(t *testing.T) {
	t.Setenv(config.EnvSnykToken, "test-token")
	cfg := config.Apply{
		Input:          "report.json",
		SnykAPIVersion: config.DefaultSnykAPIVersion,
		SnykTenant:     config.DefaultSnykTenant,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when action is missing")
	}
}

func TestLoadApply_requiresActionFlag(t *testing.T) {
	t.Setenv(config.EnvSnykToken, "test-token")
	cmd := &cobra.Command{}
	cmd.Flags().String("input", "report.json", "")
	cmd.Flags().String("action", "", "")
	cmd.Flags().String("snyk-api-version", config.DefaultSnykAPIVersion, "")
	cmd.Flags().String("snyk-tenant", config.DefaultSnykTenant, "")

	cfg, err := config.LoadApply(cmd)
	if err != nil {
		t.Fatalf("LoadApply: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error when --action omitted")
	}
}
