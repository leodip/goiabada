// Package rememberedbrowser holds remembered-browser transient secret handling, eligibility
// evaluation, ordered lock acquisition for caller-owned transactions, owner-scoped active entry
// listing, idempotent owner revocation, atomic global policy transitions, opt-in confirmation with
// predecessor rotation, cap eviction, and post-save failure cleanup, and read-only skip selection,
// locked new-skip and reuse confirmation, exact session association binding, and monotonic
// post-save last-use bookkeeping (#1169).
package rememberedbrowser
