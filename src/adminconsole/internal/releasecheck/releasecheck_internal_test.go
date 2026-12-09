package releasecheck

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNew_ProductionDefaults guards the production client settings constructed by New so a change
// to the endpoint, timeout or default transport cannot slip past tests that inject stand-in options
// (#1050 decision 1).
func TestNew_ProductionDefaults(t *testing.T) {
	t.Parallel()

	checker := New("1.12.0", true)
	require.NotNil(t, checker.httpClient)

	assert.Equal(t, "https://api.github.com/repos/leodip/goiabada/releases/latest", checker.endpoint)
	assert.Equal(t, 10*time.Second, checker.httpClient.Timeout)
	assert.Nil(t, checker.httpClient.Transport, "production client must use http.DefaultTransport (default TLS and HTTPS_PROXY)")
}
