package instance

import "regexp"

var forkBuildSuffix = regexp.MustCompile(`^(\d+\.\d+\.\d+)-\d+$`)

// stripForkBuildNumber turns a fork release tag (2.97.0-1) into the upstream
// version the fork's dashboard reports, so the two compare as equal.
func stripForkBuildNumber(version string) string {
	if m := forkBuildSuffix.FindStringSubmatch(version); m != nil {
		return m[1]
	}
	return version
}
