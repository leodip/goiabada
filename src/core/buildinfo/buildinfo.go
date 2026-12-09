// Package buildinfo holds the build stamp both servers report: the version, the build date and the
// git commit. The release builds set all three with -ldflags -X, and a binary built any other way
// reports "development" (#442).
//
// It is apart from core/builtin because these are not identifiers the two processes agree on but
// values the linker writes. Because the linker ignores an -X that names nothing, CI's Build
// validation job verifies the stamped values on the built linux/amd64 servers: smoke-test-images.sh
// checks both release images and check-native-builds.sh checks the native archive (#1092).
package buildinfo

var Version = "development"
var BuildDate = "development"
var GitCommit = "development"
