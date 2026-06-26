package discover

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/config"
	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/manifest"
	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/snyk"
)

const defaultOrgConcurrency = 4

// Options configures a discover run.
type Options struct {
	Config         config.Discover
	Snyk           *snyk.Client
	OrgConcurrency int
	Stderr         io.Writer
}

type orgScanResult struct {
	orgID          string
	orgName        string
	targetsScanned int
	skippedNoURL   int
	skippedMissing bool
	matches        []manifest.Target
}

type indexedTarget struct {
	target        snyk.Target
	normalizedURL string
	integrationID string
}

// Run executes the discover pipeline and writes the manifest.
func Run(ctx context.Context, opts Options) error {
	if opts.Snyk == nil {
		return fmt.Errorf("discover: snyk client is required")
	}
	if opts.OrgConcurrency <= 0 {
		opts.OrgConcurrency = defaultOrgConcurrency
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}

	orgIDs, orgNames, err := resolveOrgs(ctx, opts.Snyk, opts.Config)
	if err != nil {
		return err
	}
	if len(orgIDs) == 0 {
		return fmt.Errorf("discover: no organizations to scan")
	}

	results, err := scanOrgs(ctx, opts, orgIDs, orgNames)
	if err != nil {
		return err
	}

	var (
		orgsScanned    int
		orgsSkipped    int
		targetsScanned int
		skippedNoURL   int
		allMatches     []manifest.Target
	)
	for _, r := range results {
		if r.skippedMissing {
			orgsSkipped++
			continue
		}
		orgsScanned++
		targetsScanned += r.targetsScanned
		skippedNoURL += r.skippedNoURL
		allMatches = append(allMatches, r.matches...)
	}

	sort.Slice(allMatches, func(i, j int) bool {
		if allMatches[i].SnykOrgID != allMatches[j].SnykOrgID {
			return allMatches[i].SnykOrgID < allMatches[j].SnykOrgID
		}
		return allMatches[i].URL < allMatches[j].URL
	})

	m := &manifest.Manifest{
		Version:           manifest.CurrentVersion,
		GeneratedAt:       time.Now().UTC(),
		SnykTenant:        opts.Snyk.Tenant,
		SnykGroupID:       opts.Config.SnykGroupID,
		RemoveIntegration: opts.Config.RemoveIntegration,
		KeepIntegration:   opts.Config.KeepIntegration,
		Targets:           allMatches,
		Summary: manifest.Summary{
			OrgsScanned:                   orgsScanned,
			OrgsSkippedMissingIntegration: orgsSkipped,
			TargetsScanned:                targetsScanned,
			TargetsSkippedNoURL:           skippedNoURL,
		},
	}
	m.RecomputeSummary()

	if err := manifest.Write(opts.Config.Output, m); err != nil {
		return err
	}

	writeSummary(opts.Stderr, m, opts.Config.Output)
	return nil
}

func resolveOrgs(ctx context.Context, client *snyk.Client, cfg config.Discover) ([]string, map[string]string, error) {
	if len(cfg.OrgIDs) > 0 {
		names := make(map[string]string, len(cfg.OrgIDs))
		for _, id := range cfg.OrgIDs {
			names[id] = ""
		}
		return cfg.OrgIDs, names, nil
	}

	orgs, err := client.ListGroupOrgs(ctx, cfg.SnykGroupID)
	if err != nil {
		return nil, nil, err
	}
	ids := make([]string, 0, len(orgs))
	names := make(map[string]string, len(orgs))
	for _, o := range orgs {
		if o.ID == "" {
			continue
		}
		ids = append(ids, o.ID)
		names[o.ID] = strings.TrimSpace(o.Attributes.Name)
	}
	return ids, names, nil
}

func scanOrgs(ctx context.Context, opts Options, orgIDs []string, orgNames map[string]string) ([]orgScanResult, error) {
	sem := make(chan struct{}, opts.OrgConcurrency)
	results := make([]orgScanResult, len(orgIDs))

	var wg sync.WaitGroup
	errCh := make(chan error, 1)

	for i, orgID := range orgIDs {
		wg.Add(1)
		go func(idx int, id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			r, err := scanOrg(ctx, opts.Snyk, opts.Config, id, orgNames[id])
			if err != nil {
				select {
				case errCh <- fmt.Errorf("discover: org %s: %w", id, err):
				default:
				}
				return
			}
			results[idx] = r
		}(i, orgID)
	}

	wg.Wait()
	select {
	case err := <-errCh:
		return nil, err
	default:
		return results, nil
	}
}

func scanOrg(
	ctx context.Context,
	client *snyk.Client,
	cfg config.Discover,
	orgID, orgName string,
) (orgScanResult, error) {
	integrations, err := client.ListOrgIntegrations(ctx, orgID)
	if err != nil {
		return orgScanResult{}, err
	}
	byType := snyk.IntegrationTypeToID(integrations)

	removeID, removeOK := byType[cfg.RemoveIntegration]
	keepID, keepOK := byType[cfg.KeepIntegration]
	if !removeOK || !keepOK {
		slog.Info("discover: skipping org — integration not configured",
			"org_id", orgID,
			"remove_present", removeOK,
			"keep_present", keepOK,
		)
		return orgScanResult{orgID: orgID, orgName: orgName, skippedMissing: true}, nil
	}

	targets, err := client.ListTargets(ctx, orgID, cfg.RemoveIntegration, cfg.KeepIntegration)
	if err != nil {
		return orgScanResult{}, err
	}

	removeByURL := make(map[string]indexedTarget)
	keepByURL := make(map[string]indexedTarget)

	out := orgScanResult{orgID: orgID, orgName: orgName}
	for _, t := range targets {
		out.targetsScanned++

		rawURL := strings.TrimSpace(t.Attributes.URL)
		if rawURL == "" {
			out.skippedNoURL++
			continue
		}

		normalized, err := manifest.NormalizeURL(rawURL)
		if err != nil {
			out.skippedNoURL++
			continue
		}

		integrationID := snyk.TargetIntegrationID(t)
		entry := indexedTarget{
			target:        t,
			normalizedURL: normalized,
			integrationID: integrationID,
		}

		switch integrationID {
		case removeID:
			removeByURL[normalized] = entry
		case keepID:
			keepByURL[normalized] = entry
		}
	}

	for urlKey, rem := range removeByURL {
		keep, ok := keepByURL[urlKey]
		if !ok {
			continue
		}

		out.matches = append(out.matches, manifest.Target{
			SnykOrgID:             orgID,
			SnykOrgName:           orgName,
			RemoveTargetID:        rem.target.ID,
			RemoveIntegrationID:   removeID,
			RemoveIntegrationType: cfg.RemoveIntegration,
			KeepTargetID:          keep.target.ID,
			KeepIntegrationID:     keepID,
			KeepIntegrationType:   cfg.KeepIntegration,
			URL:                   urlKey,
			DisplayName:           strings.TrimSpace(rem.target.Attributes.DisplayName),
			Status:                manifest.StatusPending,
		})
	}

	return out, nil
}

func writeSummary(w io.Writer, m *manifest.Manifest, outputPath string) {
	_, _ = fmt.Fprintf(w,
		"discover: orgs_scanned=%d orgs_skipped=%d targets_scanned=%d skipped_no_url=%d duplicate_matches=%d\n",
		m.Summary.OrgsScanned,
		m.Summary.OrgsSkippedMissingIntegration,
		m.Summary.TargetsScanned,
		m.Summary.TargetsSkippedNoURL,
		m.Summary.DuplicateMatches,
	)
	_, _ = fmt.Fprintf(w, "discover: wrote %s\n", outputPath)
}
