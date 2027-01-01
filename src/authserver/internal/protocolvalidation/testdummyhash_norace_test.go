//go:build !race

package protocolvalidation

// The dummy hash the password grant compares against in this build, written out so the test does
// not read it from the code it checks. Without the race detector the selection never leaves the
// default cost, so this is today's DummyHash value (#691).
const testDummyHash = "$2a$10$eMuGMcygp.GlRRisCowUGunDzLjXEAOpn8hVbvH06VR.Ta8jqRoQ2"
