// Package cleanup is the auth server's background sweep of rows nothing will read again: expired
// and idle user sessions, expired refresh tokens and the revoked-family rows they leave, the stored
// jtis of revoked access tokens past their expiry and clock-skew allowance, authorization codes no refresh token references, pending registrations that can no longer
// complete, brand assets a day old that no brand uses, lapsed pending email changes, expired or invalidated remembered browsers, old audit logs, expired browser sessions, expired parked requests, expired shared rate-limit counters and expired DPoP proofs. Worker polls from Start until Stop.
//
// One instance sweeps per interval, whichever claims the run on the settings row first, so a
// restart does not reset the schedule and replicas do not each run their own copy. The four reaps
// outside the claim (browser sessions, parked requests, shared rate-limit counters and DPoP
// proofs) run on every instance at every poll instead, so high-rate tables do not grow for twelve
// hours (#266, #437, #394, #42, #948). A code is swept only once it is past the lifetime in which
// it could still be redeemed, so a redemption in flight never loses its row (#129).
package cleanup
