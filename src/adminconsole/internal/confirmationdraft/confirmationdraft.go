// Package confirmationdraft shares the session-draft mechanics used by console confirmation flows:
// opaque draft ID generation, expiry pruning, count limiting, and verified-subject change cleanup.
// Each feature keeps its own session key, draft payload, size budget, rendering, and confirmation
// route behavior.
package confirmationdraft

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
)

// Entry describes the ID and expiry metadata checked when pruning expired confirmation drafts.
type Entry interface {
	DraftID() string
	DraftExpiresAt() int64
}

// StoredIDTokenValidator validates an ID token previously stored in a console browser session so
// confirmation drafts survive sign-in only when the prior session already belongs to the same
// verified subject.
type StoredIDTokenValidator interface {
	DecodeAndValidateStoredIDToken(ctx context.Context, raw string) (*oauth.JWTToken, error)
}

// NewID mints a cryptographically random opaque confirmation draft identifier (16 random bytes
// encoded as unpadded URL-safe base64, 22 characters).
func NewID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", errs.Wrap(err, "unable to generate confirmation draft identifier")
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// PruneExpired drops entries with an empty identifier or an expiry at or before now, preserving
// the order of live entries and reporting whether any entry was removed.
func PruneExpired[T Entry](drafts []T, now time.Time) ([]T, bool) {
	if len(drafts) == 0 {
		return nil, false
	}
	nowUnix := now.Unix()
	live := make([]T, 0, len(drafts))
	pruned := false
	for _, d := range drafts {
		if d.DraftID() == "" || d.DraftExpiresAt() <= nowUnix {
			pruned = true
			continue
		}
		live = append(live, d)
	}
	return live, pruned
}

// KeepLatest bounds drafts to at most maxCount entries, evicting the oldest entries from the
// front of the slice when the count exceeds maxCount. A non-positive maxCount returns nil.
func KeepLatest[T any](drafts []T, maxCount int) []T {
	if maxCount <= 0 || len(drafts) == 0 {
		return nil
	}
	if len(drafts) > maxCount {
		return drafts[len(drafts)-maxCount:]
	}
	return drafts
}

// ClearOnSubjectChange deletes every listed confirmation draft key from sess when sess does not
// already hold a verified stored ID token for newSubject. Unauthenticated, unverified, malformed
// or different-subject sessions drop all listed draft keys so drafts never transfer across
// identities.
func ClearOnSubjectChange(
	ctx context.Context,
	validator StoredIDTokenValidator,
	sess *sessionstore.Session,
	newSubject string,
	draftKeys ...string,
) {
	if sess == nil || len(sess.Values) == 0 || len(draftKeys) == 0 {
		return
	}
	hasDraft := false
	for _, key := range draftKeys {
		if sess.Values[key] != nil {
			hasDraft = true
			break
		}
	}
	if !hasDraft {
		return
	}
	if sessionMatchesVerifiedSubject(ctx, validator, sess, newSubject) {
		return
	}
	for _, key := range draftKeys {
		delete(sess.Values, key)
	}
}

func sessionMatchesVerifiedSubject(
	ctx context.Context,
	validator StoredIDTokenValidator,
	sess *sessionstore.Session,
	subject string,
) bool {
	if validator == nil || subject == "" {
		return false
	}
	prevStored, ok := sess.Values[sessionkeys.JWT].(sessionkeys.StoredTokenResponse)
	if !ok {
		return false
	}
	prevIDTokenRaw := prevStored.TokenResponse().IDToken
	if prevIDTokenRaw == "" {
		return false
	}
	prevIDToken, err := validator.DecodeAndValidateStoredIDToken(ctx, prevIDTokenRaw)
	if err != nil || prevIDToken == nil {
		return false
	}
	return prevIDToken.StringClaim("sub") == subject
}
