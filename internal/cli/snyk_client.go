package cli

import (
	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/config"
	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/httpx"
	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/snyk"
)

func newSnykClient(tenant, apiVersion string, authCfg config.SnykAuth, httpClient *httpx.Client) (*snyk.Client, error) {
	if authCfg.OAuthTokenURL == "" && authCfg.OAuthClientID != "" && authCfg.OAuthClientSecret != "" {
		base, err := snyk.NormalizeAPIBase(tenant)
		if err != nil {
			return nil, err
		}
		authCfg.OAuthTokenURL = snyk.OAuthTokenURL(base)
	}

	auth, err := snyk.NewAuthenticator(authCfg, httpClient)
	if err != nil {
		return nil, err
	}
	return snyk.NewClientWithAuth(tenant, apiVersion, httpClient, auth)
}
