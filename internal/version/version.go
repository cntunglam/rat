// Package version carries the build's version string.
//
// The value is injected at build time so a released binary reports the tag it
// was built from:
//
//	go build -ldflags "-X github.com/cntunglam/rat/internal/version.Version=v0.3.0" ./cmd/rat
//
// Without the flag the binary reports "dev", which is what a local build should
// say: it is not a release.
package version

// Version is the release tag this binary was built from ("dev" when built
// without -ldflags).
var Version = "dev"
