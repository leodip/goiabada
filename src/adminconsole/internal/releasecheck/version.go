package releasecheck

import "strings"

// parsedVersion is a validated Semantic Versioning 2.0.0 version without build metadata.
type parsedVersion struct {
	major         string
	minor         string
	patch         string
	hasPrerelease bool
}

// IsNewer reports whether latest is a valid stable release version (<major>.<minor>.<patch>)
// that is strictly newer than running (a valid <major>.<minor>.<patch> with optional prerelease
// and no build metadata) according to Semantic Versioning 2.0.0 precedence (sections 2, 9 and 11).
func IsNewer(running, latest string) bool {
	runV, ok := parseRunningVersion(running)
	if !ok {
		return false
	}
	latV, ok := parseStableVersion(latest)
	if !ok {
		return false
	}
	if cmp := compareNumericStrings(latV.major, runV.major); cmp != 0 {
		return cmp > 0
	}
	if cmp := compareNumericStrings(latV.minor, runV.minor); cmp != 0 {
		return cmp > 0
	}
	if cmp := compareNumericStrings(latV.patch, runV.patch); cmp != 0 {
		return cmp > 0
	}
	// SemVer 2.0.0 section 11.3: when major, minor and patch are equal, a pre-release version has
	// lower precedence than a normal (stable) version.
	return runV.hasPrerelease
}

// parseReleaseTag validates GitHub's tag_name, accepting only v<major>.<minor>.<patch> with no
// leading zeros and nothing after it, and returns the bare <major>.<minor>.<patch> string.
func parseReleaseTag(tag string) (string, bool) {
	bare, ok := strings.CutPrefix(tag, "v")
	if !ok {
		return "", false
	}
	if _, valid := parseStableVersion(bare); !valid {
		return "", false
	}
	return bare, true
}

// parseStableVersion validates <major>.<minor>.<patch> where each number is 0 or digits not
// starting with 0, with nothing else.
func parseStableVersion(s string) (parsedVersion, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return parsedVersion{}, false
	}
	if !isStrictNumeric(parts[0]) || !isStrictNumeric(parts[1]) || !isStrictNumeric(parts[2]) {
		return parsedVersion{}, false
	}
	return parsedVersion{
		major: parts[0],
		minor: parts[1],
		patch: parts[2],
	}, true
}

// parseRunningVersion validates <major>.<minor>.<patch> optionally followed by -<prerelease> per
// SemVer 2.0.0 sections 2 and 9, with no build metadata.
func parseRunningVersion(s string) (parsedVersion, bool) {
	core, prerelease, hasPre := strings.Cut(s, "-")
	v, ok := parseStableVersion(core)
	if !ok {
		return parsedVersion{}, false
	}
	if !hasPre {
		return v, true
	}
	if prerelease == "" {
		return parsedVersion{}, false
	}
	for id := range strings.SplitSeq(prerelease, ".") {
		if !isValidPrereleaseIdentifier(id) {
			return parsedVersion{}, false
		}
	}
	v.hasPrerelease = true
	return v, true
}

// isStrictNumeric reports whether s is "0" or ASCII digits not starting with '0'.
func isStrictNumeric(s string) bool {
	if s == "" {
		return false
	}
	if len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isValidPrereleaseIdentifier validates one dot-separated SemVer 2.0.0 prerelease identifier:
// non-empty, ASCII [0-9A-Za-z-] only, and if numeric (all digits), no leading zero.
func isValidPrereleaseIdentifier(s string) bool {
	if s == "" {
		return false
	}
	allDigits := true
	for i := range len(s) {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !isDigit && !isLetter && c != '-' {
			return false
		}
		if !isDigit {
			allDigits = false
		}
	}
	if allDigits && len(s) > 1 && s[0] == '0' {
		return false
	}
	return true
}

// compareNumericStrings compares two non-empty canonical non-negative decimal integer strings
// without overflow.
func compareNumericStrings(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}
