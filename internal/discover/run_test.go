package discover_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/config"
	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/discover"
	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/httpx"
	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/manifest"
	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/snyk"
)

const testAPIVersion = "2024-10-15"

func TestRun_findsDuplicateTargets(t *testing.T) {
	orgsFixture := readFixture(t, "orgs.json")
	targetsFixture := readFixture(t, "targets.json")

	mux := http.NewServeMux()
	mux.HandleFunc("/rest/groups/g1/orgs", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(orgsFixture)
	})
	mux.HandleFunc("/v1/org/org-1/integrations", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{
			"github": "github-int-id",
			"github-cloud-app": "gca-int-id"
		}`))
	})
	mux.HandleFunc("/rest/orgs/org-1/targets", func(w http.ResponseWriter, r *http.Request) {
		got := r.URL.Query().Get("source_types")
		want := "github,github-cloud-app"
		if got != want {
			t.Errorf("source_types = %q, want %q", got, want)
		}
		_, _ = w.Write(targetsFixture)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	httpClient := httpx.NewClient(nil)
	httpClient.HTTP = srv.Client()

	snykClient, err := snyk.NewClientWithAuth(
		srv.URL,
		testAPIVersion,
		httpClient,
		&testToken{token: "test"},
	)
	if err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(t.TempDir(), "report.json")
	cfg := config.Discover{
		SnykGroupID:       "g1",
		SnykTenant:        srv.URL,
		SnykAPIVersion:    testAPIVersion,
		RemoveIntegration: "github",
		KeepIntegration:   "github-cloud-app",
		Output:            out,
	}

	if err := discover.Run(context.Background(), discover.Options{
		Config: cfg,
		Snyk:   snykClient,
		Stderr: io.Discard,
	}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	m, err := manifest.Read(out)
	if err != nil {
		t.Fatal(err)
	}

	if m.Summary.OrgsScanned != 1 {
		t.Errorf("orgs_scanned = %d, want 1", m.Summary.OrgsScanned)
	}
	if m.Summary.TargetsScanned != 4 {
		t.Errorf("targets_scanned = %d, want 4", m.Summary.TargetsScanned)
	}
	if m.Summary.TargetsSkippedNoURL != 1 {
		t.Errorf("targets_skipped_no_url = %d, want 1", m.Summary.TargetsSkippedNoURL)
	}
	if m.Summary.DuplicateMatches != 1 {
		t.Fatalf("duplicate_matches = %d, want 1", m.Summary.DuplicateMatches)
	}

	match := m.Targets[0]
	if match.RemoveTargetID != "src-target-1" {
		t.Errorf("remove_target_id = %q", match.RemoveTargetID)
	}
	if match.KeepTargetID != "dest-target-1" {
		t.Errorf("keep_target_id = %q", match.KeepTargetID)
	}
	if match.URL != "https://github.com/acme/service-a" {
		t.Errorf("url = %q", match.URL)
	}
}

func TestRun_skipsOrgMissingIntegration(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/rest/groups/g1/orgs", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(readFixture(t, "orgs.json"))
	})
	mux.HandleFunc("/v1/org/org-1/integrations", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"github": "github-int-id"}`))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	httpClient := httpx.NewClient(nil)
	httpClient.HTTP = srv.Client()

	snykClient, err := snyk.NewClientWithAuth(
		srv.URL,
		testAPIVersion,
		httpClient,
		&testToken{token: "test"},
	)
	if err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(t.TempDir(), "report.json")
	cfg := config.Discover{
		SnykGroupID:       "g1",
		SnykTenant:        srv.URL,
		SnykAPIVersion:    testAPIVersion,
		RemoveIntegration: "github",
		KeepIntegration:   "github-cloud-app",
		Output:            out,
	}

	if err := discover.Run(context.Background(), discover.Options{
		Config: cfg,
		Snyk:   snykClient,
		Stderr: io.Discard,
	}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	m, err := manifest.Read(out)
	if err != nil {
		t.Fatal(err)
	}
	if m.Summary.OrgsSkippedMissingIntegration != 1 {
		t.Errorf("orgs_skipped = %d, want 1", m.Summary.OrgsSkippedMissingIntegration)
	}
	if len(m.Targets) != 0 {
		t.Errorf("targets = %d, want 0", len(m.Targets))
	}
}

type testToken struct {
	token string
}

func (t *testToken) Authorize(_ context.Context, req *http.Request) error {
	req.Header.Set("Authorization", "token "+t.token)
	return nil
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "testdata", "fixtures", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
