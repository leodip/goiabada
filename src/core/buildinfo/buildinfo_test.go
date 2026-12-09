package buildinfo

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestStampDefaults pins what a binary built without the release builds' -X flags reports. The
// release builds stamp all three, and Build validation verifies them on the built linux/amd64
// servers through smoke-test-images.sh (images) and check-native-builds.sh (native archive)
// (#442, #1092).
func TestStampDefaults(t *testing.T) {
	assert.Equal(t, "development", Version)
	assert.Equal(t, "development", BuildDate)
	assert.Equal(t, "development", GitCommit)
}
