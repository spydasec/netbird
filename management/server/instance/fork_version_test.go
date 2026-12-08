package instance

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFetchGitHubRelease_StripsForkBuildNumber(t *testing.T) {
	tests := []struct {
		tagName  string
		expected string
	}{
		{tagName: "v2.100.0-1", expected: "2.100.0"},
		{tagName: "v2.100.0-12", expected: "2.100.0"},
		{tagName: "v2.100.0", expected: "2.100.0"},
		// Pre-release labels name the release itself and are kept.
		{tagName: "v2.0.0-beta.1", expected: "2.0.0-beta.1"},
		{tagName: "v2.0.0-rc.1", expected: "2.0.0-rc.1"},
	}

	for _, tc := range tests {
		t.Run(tc.tagName, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(githubRelease{TagName: tc.tagName})
			}))
			defer server.Close()

			m := &DefaultManager{httpClient: &http.Client{Timeout: 5 * time.Second}}
			version, err := m.fetchGitHubRelease(context.Background(), server.URL)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, version, "dashboard latest version for tag %s", tc.tagName)
		})
	}
}
