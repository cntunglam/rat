package version

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A build without -ldflags must say so: "dev" is not a release, and a binary
// reporting a fake version would be worse than reporting none.
func TestVersion_DefaultsToDev(t *testing.T) {
	assert.Equal(t, "dev", Version)
	assert.NotContains(t, strings.ToLower(Version), "aipentest",
		"the legacy product name must never appear in the reported version")
}
