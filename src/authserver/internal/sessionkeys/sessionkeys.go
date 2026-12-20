// Package sessionkeys names the auth server's browser session and the keys of its server-side
// row. Every value here is stored data: a live session carries these spellings, so renaming one
// signs every browser out at deploy. Request-scoped values are not session keys and live in
// reqctx (#433).
package sessionkeys

// AuthServerSessionName is the name of the auth server's own browser session, and the row
// set its server-side sessions are stored under.
//
// The admin console's name stays in core, because the auth server's session backend writes
// the admin console's rows and the two processes must agree on that string or the admin
// console's sessions are written under a name it does not read (#266). Nothing outside this
// module names this one (#351).
const AuthServerSessionName string = "authserver"

const SessionIdentifier string = "SessionIdentifier"

// AuthContexts holds the sign-ins a browser has in progress, up to ceremony.MaxHeldCeremonies of
// them, least recently written first. Only ceremony.Store reads or writes it (#246).
const AuthContexts string = "AuthContexts"

// RetiredAuthContext is the key a browser's one sign-in in progress was held under before #246,
// in a shape this binary does not read. Nothing reads it: ceremony.Store removes it the first time
// it writes a browser's session, so a sign-in in progress at the upgrade starts again.
const RetiredAuthContext string = "AuthContext"

// LinkMarker holds the marker written once an emailed reset or activation
// link has been validated, so the rest of the flow runs on a URL carrying no
// credential (#112).
//
// One key for both flows rather than one each: a user is in one of them at a time,
// and sharing the key is what lets a marker belonging to the other flow be told
// apart from no marker at all.
const LinkMarker string = "LinkMarker"

// KeepSignedIn holds the answer the user gave the post-authentication "Stay signed in on this
// browser?" question, under the Let each user choose setting, at the browser session's last
// password entry: true for Yes, false for No. It is absent when that entry skipped the question
// (under Always or Never, or for an administrator) and on a session signed in before the setting
// existed; the store reads an absent answer as No, since no one gave consent to a cookie that
// outlives the browser (#743 decisions 2 and 5, #1167).
const KeepSignedIn string = "KeepSignedIn"

// KeepSignedInPasswordAt holds the instant, RFC 3339 in UTC with nanoseconds, of the password entry
// the answer under KeepSignedIn was given at, present whenever that entry's ceremony recorded one,
// with or without an answer. An older completion that reaches the browser session after a newer one
// leaves the newer answer as it is, ordered by this instant (#743 decision 2). Only ceremony.Store
// reads or writes it.
const KeepSignedInPasswordAt string = "KeepSignedInPasswordAt"

// NeverKeepSignedIn marks a browser session whose last password entry was for a user holding an
// administrative permission (#778, #1107 decision 7): when true, the session's cookie ends with the
// browser under every Keep users signed in mode, including Always, ahead of the mode check. It is
// distinct from a No or absent KeepSignedIn answer (which Always overrides), is written with
// the password entry under the same KeepSignedInPasswordAt ordering, and is deleted when a later
// password entry is for a user holding no administrative permission.
const NeverKeepSignedIn string = "NeverKeepSignedIn"

// AccountLaunches holds active client-launched authserver account-card contexts keyed by flow ID,
// bounded FIFO, so card pages render in the referring client's brand and know where to return
// (#1275). Only accountlaunch.Store reads or writes it.
const AccountLaunches string = "AccountLaunches"

// AccountDeleteProofs holds flow-scoped single-use 5-minute Delete Account fresh-authentication
// proofs minted when an internal Delete Account step-up ceremony completes (#1275). Only
// accountlaunch.Store reads or writes it.
const AccountDeleteProofs string = "AccountDeleteProofs"

// AccountCardFlash holds a one-time PRG status notice for an authserver account card (#1276).
const AccountCardFlash string = "AccountCardFlash"

// AccountRecoveryCodesFlash holds newly minted one-time recovery codes across PRG redirects and
// reloads of /account/otp or /account/recovery-codes until the user clicks Done/Cancel, an
// invalidating account or session change occurs, or the 15-minute flash expires (#1276, #1288).
const AccountRecoveryCodesFlash string = "AccountRecoveryCodesFlash"
