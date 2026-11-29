// Package version holds build-time information injected via -ldflags.
package version

// These variables are overwritten at build time:
//
//	-X github.com/zigorminsk-debug/dashboard-client/internal/version.Version=1.0.5
var (
	// Version is the semantic version of the build (MAJOR.MINOR.BUILD).
	Version = "0.0.0-dev"
	// Commit is the git commit the binary was built from.
	Commit = ""
	// BuildDate is the UTC build timestamp.
	BuildDate = ""
	// Repo is the GitHub repository used for auto-updates.
	Repo = "zigorminsk-debug/dashboard-client"
	// Variant distinguishes binaries built with an older Go toolchain for
	// legacy Windows (7 / 2008 R2 / 2012). Empty for the regular build.
	Variant = ""
)
