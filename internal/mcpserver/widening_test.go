package mcpserver

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsWidening(t *testing.T) {
	// Arguments: (priorIn, priorOut, newIn, newOut).
	assert.True(t, isWidening(nil, nil, []string{"a.x.com"}, nil))                             // first host
	assert.False(t, isWidening([]string{"a.x.com"}, nil, []string{"a.x.com"}, nil))            // re-approve
	assert.True(t, isWidening([]string{"*.x.com"}, nil, []string{"a.x.com"}, nil))             // subset NOT covered
	assert.True(t, isWidening([]string{"10.0.0.0/24"}, nil, []string{"10.0.0.5"}, nil))        // CIDR member NOT covered
	assert.False(t, isWidening([]string{"a.x.com", "b.x.com"}, nil, []string{"a.x.com"}, nil)) // narrow
	assert.False(t, isWidening([]string{"a.x.com"}, nil, nil, nil))                            // empty request
	assert.True(t, isWidening([]string{"a.x.com"}, nil, []string{"a.x.com", "c.x.com"}, nil))  // one new of many

	// Removing a previously-present out_of_scope entry widens reach.
	assert.True(t, isWidening([]string{"a.x.com"}, []string{"secret.x.com"}, []string{"a.x.com"}, nil))
	assert.False(t, isWidening([]string{"a.x.com"}, []string{"secret.x.com"}, []string{"a.x.com"}, []string{"secret.x.com"})) // still out
	assert.True(t, isWidening([]string{"a.x.com"}, []string{"secret.x.com"}, []string{"a.x.com"}, []string{"other.x.com"}))   // secret dropped
	assert.False(t, isWidening([]string{"a.x.com"}, nil, []string{"a.x.com"}, []string{"new.x.com"}))                         // adding out_of_scope is not widening
}
