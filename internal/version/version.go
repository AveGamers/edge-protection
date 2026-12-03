// Package version exposes build metadata.
//
// Values are injected at link time by the Makefile. The zero values are what
// you get from a plain "go build", which is fine for development but must
// never appear in a release — update.sh relies on Version to decide whether a
// rollback is warranted.
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

var (
	// Version is the release version, e.g. "0.3.1". "dev" outside releases.
	Version = "dev"

	// Commit is the git revision the binary was built from.
	Commit = "unknown"

	// BuildDate is the RFC 3339 build timestamp.
	BuildDate = "unknown"
)

// Info is a machine-readable build description, served by the API and used by
// update.sh.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"buildDate"`
	GoVersion string `json:"goVersion"`
	Platform  string `json:"platform"`
	Dirty     bool   `json:"dirty"`
}

// Get returns the build metadata of the running binary.
func Get() Info {
	return Info{
		Version:   Version,
		Commit:    Commit,
		BuildDate: BuildDate,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
		Dirty:     builtDirty(),
	}
}

// String renders the metadata for --version output.
func (i Info) String() string {
	s := fmt.Sprintf("%s (commit %s, built %s, %s, %s)",
		i.Version, i.Commit, i.BuildDate, i.GoVersion, i.Platform)
	if i.Dirty {
		s += " [dirty worktree]"
	}
	return s
}

// builtDirty reports whether the working tree had uncommitted changes at build
// time. Go records this itself, so it stays honest even if someone builds
// without the Makefile.
func builtDirty() bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.modified" {
			return s.Value == "true"
		}
	}
	return false
}
