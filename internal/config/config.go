package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

const (
	EnvSnykAPI        = "SNYK_API"
	DefaultSnykTenant = "api.snyk.io"
	ActionDelete      = "delete"
	ActionDeactivate  = "deactivate"
	ActionActivate    = "activate"
)

// ResolveSnykTenant returns the API base to use.
func ResolveSnykTenant(flagValue string, flagChanged bool) string {
	if flagChanged {
		if v := strings.TrimSpace(flagValue); v != "" {
			return v
		}
	}
	if v := strings.TrimSpace(os.Getenv(EnvSnykAPI)); v != "" {
		return v
	}
	if v := strings.TrimSpace(flagValue); v != "" {
		return v
	}
	return DefaultSnykTenant
}

// LoadDiscover reads discover flags into Discover config.
func LoadDiscover(cmd *cobra.Command) (Discover, error) {
	groupID, _ := cmd.Flags().GetString("snyk-group-id")
	orgIDs, _ := cmd.Flags().GetStringArray("org-id")
	tenant, _ := cmd.Flags().GetString("snyk-tenant")
	apiVersion, _ := cmd.Flags().GetString("snyk-api-version")
	remove, _ := cmd.Flags().GetString("remove-integration")
	keep, _ := cmd.Flags().GetString("keep-integration")
	output, _ := cmd.Flags().GetString("output")

	tenantChanged := cmd.Flags().Changed("snyk-tenant")
	resolvedTenant := ResolveSnykTenant(tenant, tenantChanged)
	snykAuth, err := LoadSnykAuth(resolvedTenant)
	if err != nil {
		return Discover{}, err
	}

	return Discover{
		SnykAuth:          snykAuth,
		SnykGroupID:       strings.TrimSpace(groupID),
		OrgIDs:            trimNonEmpty(orgIDs),
		SnykTenant:        resolvedTenant,
		SnykAPIVersion:    strings.TrimSpace(apiVersion),
		RemoveIntegration: strings.TrimSpace(remove),
		KeepIntegration:   strings.TrimSpace(keep),
		Output:            strings.TrimSpace(output),
	}, nil
}

func (c Discover) Validate() error {
	if err := c.SnykAuth.Validate(c.SnykTenant); err != nil {
		return err
	}
	if c.SnykGroupID == "" && len(c.OrgIDs) == 0 {
		return errors.New("either --snyk-group-id or at least one --org-id is required")
	}
	if c.Output == "" {
		return errors.New("--output is required")
	}
	if c.SnykAPIVersion == "" {
		return errors.New("--snyk-api-version is required")
	}
	if c.RemoveIntegration == "" {
		return errors.New("--remove-integration is required")
	}
	if c.KeepIntegration == "" {
		return errors.New("--keep-integration is required")
	}
	if c.RemoveIntegration == c.KeepIntegration {
		return errors.New("--remove-integration and --keep-integration must differ")
	}
	return nil
}

// LoadApply reads apply flags into Apply config.
func LoadApply(cmd *cobra.Command) (Apply, error) {
	input, _ := cmd.Flags().GetString("input")
	action, _ := cmd.Flags().GetString("action")
	confirm, _ := cmd.Flags().GetBool("confirm")
	resume, _ := cmd.Flags().GetBool("resume")
	failFast, _ := cmd.Flags().GetBool("fail-fast")
	tenant, _ := cmd.Flags().GetString("snyk-tenant")
	apiVersion, _ := cmd.Flags().GetString("snyk-api-version")

	tenantChanged := cmd.Flags().Changed("snyk-tenant")
	resolvedTenant := ResolveSnykTenant(tenant, tenantChanged)
	snykAuth, err := LoadSnykAuth(resolvedTenant)
	if err != nil {
		return Apply{}, err
	}

	action = strings.TrimSpace(action)

	return Apply{
		SnykAuth:       snykAuth,
		Input:          strings.TrimSpace(input),
		Action:         action,
		Confirm:        confirm,
		Resume:         resume,
		FailFast:       failFast,
		SnykTenant:     resolvedTenant,
		SnykAPIVersion: strings.TrimSpace(apiVersion),
	}, nil
}

func (c Apply) Validate() error {
	if err := c.SnykAuth.Validate(c.SnykTenant); err != nil {
		return err
	}
	if c.Input == "" {
		return errors.New("--input is required")
	}
	if c.SnykAPIVersion == "" {
		return errors.New("--snyk-api-version is required")
	}
	if c.Action == "" {
		return errors.New("--action is required (delete, deactivate, or activate)")
	}
	switch c.Action {
	case ActionDelete, ActionDeactivate, ActionActivate:
	default:
		return fmt.Errorf("unsupported --action %q (use %s, %s, or %s)", c.Action, ActionDelete, ActionDeactivate, ActionActivate)
	}
	return nil
}

func trimNonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// SourceTypes returns comma-separated source_types for the targets API.
func (c Discover) SourceTypes() string {
	return fmt.Sprintf("%s,%s", c.RemoveIntegration, c.KeepIntegration)
}
