// Package rememberedbrowser holds remembered-browser transient secret handling, eligibility
// evaluation, ordered lock acquisition for caller-owned transactions, owner-scoped active entry
// listing, idempotent owner revocation, atomic global policy transitions, and opt-in confirmation
// with predecessor rotation, cap eviction, and post-save failure cleanup (#1169).
package rememberedbrowser
