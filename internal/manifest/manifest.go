package manifest

import "time"

// CurrentVersion is the only supported manifest schema version.
const CurrentVersion = 1

// Status is the lifecycle state of a manifest target entry.
type Status string

const (
	StatusPending     Status = "pending"
	StatusDeleted     Status = "deleted"
	StatusDeactivated Status = "deactivated"
	StatusFailed      Status = "failed"
	StatusSkipped     Status = "skipped"
)

// Valid reports whether s is a known status value.
func (s Status) Valid() bool {
	switch s {
	case StatusPending, StatusDeleted, StatusDeactivated, StatusFailed, StatusSkipped:
		return true
	default:
		return false
	}
}

// Manifest is the discover → apply contract (schema v1).
type Manifest struct {
	Version           int       `json:"version"`
	GeneratedAt       time.Time `json:"generated_at"`
	SnykTenant        string    `json:"snyk_tenant"`
	SnykGroupID       string    `json:"snyk_group_id,omitempty"`
	RemoveIntegration string    `json:"remove_integration"`
	KeepIntegration   string    `json:"keep_integration"`
	Targets           []Target  `json:"targets"`
	Summary           Summary   `json:"summary"`
}

// Target is one duplicate remove-side target to delete after review.
type Target struct {
	SnykOrgID             string     `json:"snyk_org_id"`
	SnykOrgName           string     `json:"snyk_org_name,omitempty"`
	RemoveTargetID        string     `json:"remove_target_id"`
	RemoveIntegrationID   string     `json:"remove_integration_id"`
	RemoveIntegrationType string     `json:"remove_integration_type"`
	KeepTargetID          string     `json:"keep_target_id"`
	KeepIntegrationID     string     `json:"keep_integration_id"`
	KeepIntegrationType   string     `json:"keep_integration_type"`
	URL                   string     `json:"url"`
	DisplayName           string     `json:"display_name,omitempty"`
	Status                Status     `json:"status"`
	Error                 *string    `json:"error"`
	AppliedAt             *time.Time `json:"applied_at"`
}

// Summary holds aggregate counts for reporting.
type Summary struct {
	OrgsScanned                   int `json:"orgs_scanned"`
	OrgsSkippedMissingIntegration int `json:"orgs_skipped_missing_integration"`
	TargetsScanned                int `json:"targets_scanned"`
	TargetsSkippedNoURL           int `json:"targets_skipped_no_url"`
	DuplicateMatches              int `json:"duplicate_matches"`
	TargetsDeactivated            int `json:"targets_deactivated,omitempty"`
	TargetsDeleted                int `json:"targets_deleted"`
	TargetsFailed                 int `json:"targets_failed"`
	TargetsSkipped                int `json:"targets_skipped,omitempty"`
}

// Validate checks manifest version and target statuses.
func (m *Manifest) Validate() error {
	if m == nil {
		return ErrNilManifest
	}
	if m.Version != CurrentVersion {
		return ErrUnsupportedVersion
	}
	for i := range m.Targets {
		if !m.Targets[i].Status.Valid() {
			return ErrInvalidStatus
		}
	}
	return nil
}

// RecomputeSummary updates summary counts from target statuses.
func (m *Manifest) RecomputeSummary() {
	if m == nil {
		return
	}
	var deleted, deactivated, failed, skipped int
	for _, t := range m.Targets {
		switch t.Status {
		case StatusDeleted:
			deleted++
		case StatusDeactivated:
			deactivated++
		case StatusFailed:
			failed++
		case StatusSkipped:
			skipped++
		}
	}
	m.Summary.DuplicateMatches = len(m.Targets)
	m.Summary.TargetsDeleted = deleted
	m.Summary.TargetsDeactivated = deactivated
	m.Summary.TargetsFailed = failed
	m.Summary.TargetsSkipped = skipped
}
