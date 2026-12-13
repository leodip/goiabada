package ceremony

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/securerandom"
)

const (
	// MinRememberBrowserDays and MaxRememberBrowserDays are the valid inclusive bounds for a
	// remembered-browser offer or accepted duration (#1168 decisions 2, 3 and 6).
	MinRememberBrowserDays = 1
	MaxRememberBrowserDays = 90

	redactedRememberBrowserValue = "[redacted]"
)

var (
	_ fmt.Stringer     = OpaqueSkipReference{}
	_ fmt.GoStringer   = OpaqueSkipReference{}
	_ slog.LogValuer   = OpaqueSkipReference{}
	_ json.Marshaler   = OpaqueSkipReference{}
	_ json.Unmarshaler = (*OpaqueSkipReference)(nil)

	_ fmt.Stringer   = RememberBrowserSkip{}
	_ fmt.GoStringer = RememberBrowserSkip{}
	_ slog.LogValuer = RememberBrowserSkip{}

	_ fmt.Stringer   = RememberBrowserBoundSkip{}
	_ fmt.GoStringer = RememberBrowserBoundSkip{}
	_ slog.LogValuer = RememberBrowserBoundSkip{}
)

// RememberBrowserProofKind identifies the trusted second-factor proof carried by a pending
// remembered-browser opt-in (#1172 decision 3). Only RememberBrowserProofKindPasswordAndExistingTOTP
// is accepted; every other value fails closed.
type RememberBrowserProofKind string

const (
	// RememberBrowserProofKindPasswordAndExistingTOTP matches
	// rememberedbrowser.ProofKindPasswordAndExistingTOTP without introducing a package cycle.
	RememberBrowserProofKindPasswordAndExistingTOTP RememberBrowserProofKind = "password_and_existing_totp"
)

// RememberBrowserWorkKind classifies the remembered-browser work state held on a ceremony attempt
// (#1172 decision 4).
type RememberBrowserWorkKind string

const (
	// RememberBrowserWorkNone means the attempt holds no offer, pending opt-in, pending skip, or
	// spent remembered-browser work.
	RememberBrowserWorkNone RememberBrowserWorkKind = ""
	// RememberBrowserWorkOffer means an eligible OTP form rendered an active offer keyed by OfferID.
	RememberBrowserWorkOffer RememberBrowserWorkKind = "offer"
	// RememberBrowserWorkOptIn means verified enrolled TOTP accepted an offer and recorded pending
	// opt-in work keyed by OfferID, waiting to be consumed once at binding.
	RememberBrowserWorkOptIn RememberBrowserWorkKind = "opt_in"
	// RememberBrowserWorkSkip means level 2 selection recorded provisional skip work keyed by a
	// fresh server-only random AttemptID, waiting to be consumed once at binding.
	RememberBrowserWorkSkip RememberBrowserWorkKind = "skip"
	// RememberBrowserWorkSpent means pending remembered-browser work in this attempt was already
	// consumed at binding and cannot be consumed again.
	RememberBrowserWorkSpent RememberBrowserWorkKind = "spent"
)

// RememberBrowserOffer is the active offer shown on an eligible OTP form (#1172 decision 3).
// Each eligible render (including error re-renders) mints a fresh random OfferID and saves the
// bounded DisplayedDays = min(frozenMaxDays, currentLifetimeDays).
type RememberBrowserOffer struct {
	OfferID       string `json:"OfferId"`
	DisplayedDays int    `json:"DisplayedDays"`
}

// RememberBrowserOptIn is the accepted, single-use pending opt-in recorded after verified,
// already-enrolled TOTP success before leaving level2_otp (#1172 decisions 3 and 4).
//
// It carries bounded displayed and accepted durations, the trusted proof kind, verification
// instants, and the password's original generations so binding can reconstruct CreationProof
// without inferring proof from AMR or rerunning PurposeCreate after leaving level2_otp.
// Never stores cookie secrets, digests, or OTP codes.
type RememberBrowserOptIn struct {
	OfferID             string                   `json:"OfferId"`
	DisplayedDays       int                      `json:"DisplayedDays"`
	AcceptedDays        int                      `json:"AcceptedDays"`
	ProofKind           RememberBrowserProofKind `json:"ProofKind"`
	PasswordVerifiedAt  time.Time                `json:"PasswordVerifiedAt"`
	OTPVerifiedAt       time.Time                `json:"OtpVerifiedAt"`
	AuthStateGeneration *int64                   `json:"AuthStateGeneration"`
	OTPConfigGeneration *int64                   `json:"OtpConfigGeneration"`
}

// OpaqueSkipReference carries #1169's marshaled rememberedbrowser.SkipReference JSON across
// server-side ceremony persistence without importing package rememberedbrowser (which imports
// ceremony.PasswordProofMaxAge) (#1172 decision 3). It holds only non-secret JSON object bytes,
// redacts across formatting and slog, and fails closed to empty on null or non-object JSON.
type OpaqueSkipReference struct {
	raw string
}

// RememberBrowserSkip is the single-use provisional skip recorded at level 2 selection (#1172
// decisions 3 and 4). AttemptID is a fresh server-only random key identifying this one attempt's
// skip (never sent to the browser); Reference holds #1169's opaque, redacted JSON SkipReference
// without cookie secrets or digests.
type RememberBrowserSkip struct {
	AttemptID string              `json:"AttemptId"`
	Reference OpaqueSkipReference `json:"Reference"`
}

// RememberBrowserBoundSkip is the non-secret trusted bound snapshot recorded on a ceremony only
// after a confirmed fresh remembered-browser skip bound successfully to a user session (#1172
// decision 8). It is kept separate from RememberBrowserSkip and RememberBrowserSpent so spent
// permission to bind can never be reused while PurposeIssueBoundSkip verifies the exact bound
// proof against live rows through code insertion.
type RememberBrowserBoundSkip struct {
	UserID              int64           `json:"UserId"`
	SessionIdentifier   string          `json:"SessionIdentifier"`
	ACRLevel            record.ACRLevel `json:"AcrLevel"`
	AuthMethods         string          `json:"AuthMethods"`
	PasswordVerifiedAt  time.Time       `json:"PasswordVerifiedAt"`
	AuthenticatedAt     time.Time       `json:"AuthenticatedAt"`
	ManagementID        string          `json:"ManagementId"`
	AuthStateGeneration *int64          `json:"AuthStateGeneration"`
	OTPConfigGeneration *int64          `json:"OtpConfigGeneration"`
}

// RememberBrowserExpectation is the exact prior state a conditional ceremony write requires on the
// fresh browser-session record inside ChangeAndSave (#1172 decision 4). Every field is checked on
// every try: CeremonyID, Stage, Kind, Key, and Revision must all match fresh state. An empty
// CeremonyID, Stage, or Revision never matches.
type RememberBrowserExpectation struct {
	CeremonyID string
	Stage      AuthState
	Kind       RememberBrowserWorkKind
	Key        string
	Revision   string
}

// ConsumedRememberedBrowserWork is the single-use pending remembered-browser opt-in or skip
// atomically taken from the ceremony at binding by Store.ConsumeRememberedBrowserWork (#1172
// decision 4). Exactly one of OptIn or Skip is non-nil. NextRevision is the fresh revision written
// onto the stored ceremony as it moved to RememberBrowserWorkSpent, which the winning completion
// uses to advance out of completion or fall back on a failed skip.
type ConsumedRememberedBrowserWork struct {
	Kind         RememberBrowserWorkKind
	OptIn        *RememberBrowserOptIn
	Skip         *RememberBrowserSkip
	NextRevision string
}

func isValidRememberBrowserDays(days int) bool {
	return days >= MinRememberBrowserDays && days <= MaxRememberBrowserDays
}

// NewRememberBrowserToken mints a fresh random opaque token for offer IDs, server-only skip
// attempt IDs, and attempt revisions, using the same cryptographic alphabet and length as NewID.
func NewRememberBrowserToken() string {
	return securerandom.StringFromAlphabet(IDLength, idAlphabet)
}

func newDistinctRevision(previous string) string {
	for {
		rev := NewRememberBrowserToken()
		if subtle.ConstantTimeCompare([]byte(rev), []byte(previous)) != 1 {
			return rev
		}
	}
}

// NewRememberBrowserOffer builds a fresh offer with a random OfferID and bounded displayed days
// (min of frozenMaxDays and currentDays, both required in 1..90).
func NewRememberBrowserOffer(frozenMaxDays, currentDays int) (*RememberBrowserOffer, bool) {
	if !isValidRememberBrowserDays(frozenMaxDays) || !isValidRememberBrowserDays(currentDays) {
		return nil, false
	}
	return &RememberBrowserOffer{
		OfferID:       NewRememberBrowserToken(),
		DisplayedDays: min(frozenMaxDays, currentDays),
	}, true
}

// ValidForCeiling reports whether o carries a non-empty OfferID and a valid displayed duration
// bounded by frozenMaxDays.
func (o *RememberBrowserOffer) ValidForCeiling(frozenMaxDays int) bool {
	return o != nil &&
		o.OfferID != "" &&
		isValidRememberBrowserDays(frozenMaxDays) &&
		isValidRememberBrowserDays(o.DisplayedDays) &&
		o.DisplayedDays <= frozenMaxDays
}

// Matches reports whether submittedOfferID matches this offer's non-empty OfferID in constant time
// and the offer carries a valid displayed duration (1..90 days).
func (o *RememberBrowserOffer) Matches(submittedOfferID string) bool {
	if o == nil || o.OfferID == "" || !isValidRememberBrowserDays(o.DisplayedDays) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(o.OfferID), []byte(submittedOfferID)) == 1
}

// NewOpaqueSkipReference marshals a non-secret skip reference (such as rememberedbrowser.SkipReference)
// into an opaque JSON object carrier. Null or empty-object JSON produces an empty carrier.
func NewOpaqueSkipReference(v any) (OpaqueSkipReference, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return OpaqueSkipReference{}, err
	}
	var ref OpaqueSkipReference
	if err := ref.UnmarshalJSON(raw); err != nil {
		return OpaqueSkipReference{}, err
	}
	return ref, nil
}

// IsPresent reports whether this carrier holds a non-empty JSON object.
func (r OpaqueSkipReference) IsPresent() bool {
	return r.raw != ""
}

// Decode unmarshals the carried JSON into dst. An empty carrier decodes as JSON null so callers
// unmarshaling into rememberedbrowser.SkipReference fail closed to the unselected zero value.
func (r OpaqueSkipReference) Decode(dst any) error {
	if r.raw == "" {
		return json.Unmarshal([]byte("null"), dst)
	}
	return json.Unmarshal([]byte(r.raw), dst)
}

func (r OpaqueSkipReference) MarshalJSON() ([]byte, error) {
	if r.raw == "" {
		return []byte("null"), nil
	}
	return []byte(r.raw), nil
}

func (r *OpaqueSkipReference) UnmarshalJSON(data []byte) error {
	*r = OpaqueSkipReference{}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, trimmed); err != nil {
		return err
	}
	normalized := compact.Bytes()
	if len(normalized) <= 2 || normalized[0] != '{' || normalized[len(normalized)-1] != '}' {
		return nil
	}
	r.raw = compact.String()
	return nil
}

func (r OpaqueSkipReference) String() string   { return redactedRememberBrowserValue }
func (r OpaqueSkipReference) GoString() string { return redactedRememberBrowserValue }
func (r OpaqueSkipReference) LogValue() slog.Value {
	return slog.StringValue(redactedRememberBrowserValue)
}

// NewRememberBrowserSkip builds provisional skip evidence with a fresh server-only random
// AttemptID beside the opaque skip reference. Returns (nil, false) when reference is empty.
func NewRememberBrowserSkip(reference OpaqueSkipReference) (*RememberBrowserSkip, bool) {
	if !reference.IsPresent() {
		return nil, false
	}
	return &RememberBrowserSkip{
		AttemptID: NewRememberBrowserToken(),
		Reference: reference,
	}, true
}

// Valid reports whether s holds a non-empty AttemptID and a present opaque reference.
func (s RememberBrowserSkip) Valid() bool {
	return s.AttemptID != "" && s.Reference.IsPresent()
}

// ValidForContext reports whether s is structurally valid and ac carries a complete fresh password
// attempt with positive remembered-browser ceiling and consistent password generations.
func (s RememberBrowserSkip) ValidForContext(ac *AuthContext) bool {
	if !s.Valid() || ac == nil {
		return false
	}
	if !isValidRememberBrowserDays(ac.request.RememberBrowserMaxDays) {
		return false
	}
	if !ac.Level1AuthCompleted || ac.PasswordVerifiedAt == nil || ac.PasswordVerifiedAt.IsZero() {
		return false
	}
	if ac.PasswordAuthStateGeneration == nil || *ac.PasswordAuthStateGeneration < 0 ||
		ac.AuthStateGeneration != *ac.PasswordAuthStateGeneration {
		return false
	}
	if ac.PasswordOTPConfigGeneration == nil || *ac.PasswordOTPConfigGeneration < 0 {
		return false
	}
	return true
}

func cloneRememberBrowserSkip(s *RememberBrowserSkip) *RememberBrowserSkip {
	if s == nil {
		return nil
	}
	copied := *s
	return &copied
}

func (s RememberBrowserSkip) String() string   { return redactedRememberBrowserValue }
func (s RememberBrowserSkip) GoString() string { return redactedRememberBrowserValue }
func (s RememberBrowserSkip) LogValue() slog.Value {
	return slog.StringValue(redactedRememberBrowserValue)
}

func (s RememberBrowserBoundSkip) String() string   { return redactedRememberBrowserValue }
func (s RememberBrowserBoundSkip) GoString() string { return redactedRememberBrowserValue }
func (s RememberBrowserBoundSkip) LogValue() slog.Value {
	return slog.StringValue(redactedRememberBrowserValue)
}

// canonicalRememberedBrowserMethods is the exact stored auth_methods pair for a remembered-browser
// skip ("pwd remembered_browser") (#1168 decision 8, #1172 decisions 6 and 8).
const canonicalRememberedBrowserMethods = "pwd " + oidc.AMRRememberedBrowser

// IsCanonicalRememberedBrowserMethods reports whether authMethods is the exact canonical
// remembered-browser skip pair "pwd remembered_browser" in that order with one space (#1168
// decision 8, #1172 decision 6). Repeated, reversed, mixed, or malformed values return false.
func IsCanonicalRememberedBrowserMethods(authMethods string) bool {
	return authMethods == canonicalRememberedBrowserMethods
}

// authTimePrecision matches user_sessions.auth_time microsecond precision across engines (#538).
const authTimePrecision = time.Microsecond

func sameAuthInstant(a, b time.Time) bool {
	return a.Sub(b).Abs() < authTimePrecision
}

// NewRememberBrowserBoundSkip builds the trusted non-secret bound snapshot for a confirmed fresh
// remembered-browser skip bound to userSession (#1172 decision 8). Returns (nil, false) when any
// required proof, session, canonical method, association, or generation field is missing or
// inconsistent.
func (ac *AuthContext) NewRememberBrowserBoundSkip(userSession *record.UserSession) (*RememberBrowserBoundSkip, bool) {
	if ac == nil || userSession == nil {
		return nil, false
	}
	if !isValidRememberBrowserDays(ac.request.RememberBrowserMaxDays) {
		return nil, false
	}
	if !ac.Level1AuthCompleted || ac.UserID <= 0 || userSession.UserID != ac.UserID {
		return nil, false
	}
	if userSession.SessionIdentifier == "" {
		return nil, false
	}
	if userSession.ACRLevel != record.ACRLevel2Optional || userSession.AuthMethods != canonicalRememberedBrowserMethods {
		return nil, false
	}
	if !userSession.RememberedBrowserManagementID.Valid ||
		!record.IsCanonicalRememberedBrowserManagementID(userSession.RememberedBrowserManagementID.String) {
		return nil, false
	}
	if ac.PasswordVerifiedAt == nil || ac.PasswordVerifiedAt.IsZero() ||
		userSession.PasswordAuthTime.IsZero() || userSession.AuthTime.IsZero() {
		return nil, false
	}
	if !sameAuthInstant(*ac.PasswordVerifiedAt, userSession.PasswordAuthTime) ||
		!sameAuthInstant(userSession.AuthTime, userSession.PasswordAuthTime) {
		return nil, false
	}
	if ac.PasswordAuthStateGeneration == nil || *ac.PasswordAuthStateGeneration < 0 ||
		ac.AuthStateGeneration != *ac.PasswordAuthStateGeneration ||
		userSession.AuthStateGeneration != ac.AuthStateGeneration {
		return nil, false
	}
	if ac.PasswordOTPConfigGeneration == nil || *ac.PasswordOTPConfigGeneration < 0 ||
		userSession.OTPConfigGeneration != *ac.PasswordOTPConfigGeneration {
		return nil, false
	}
	if ac.OTPConfigGeneration != nil && *ac.OTPConfigGeneration != userSession.OTPConfigGeneration {
		return nil, false
	}

	authGen := userSession.AuthStateGeneration
	otpGen := userSession.OTPConfigGeneration
	return &RememberBrowserBoundSkip{
		UserID:              userSession.UserID,
		SessionIdentifier:   userSession.SessionIdentifier,
		ACRLevel:            userSession.ACRLevel,
		AuthMethods:         userSession.AuthMethods,
		PasswordVerifiedAt:  userSession.PasswordAuthTime.UTC(),
		AuthenticatedAt:     userSession.AuthTime.UTC(),
		ManagementID:        userSession.RememberedBrowserManagementID.String,
		AuthStateGeneration: &authGen,
		OTPConfigGeneration: &otpGen,
	}, true
}

// ValidForContext reports whether s is structurally valid and matches ac's fresh password proof,
// canonical remembered-browser methods, optional level, and generations (#1172 decision 8).
func (s RememberBrowserBoundSkip) ValidForContext(ac *AuthContext) bool {
	if ac == nil {
		return false
	}
	if !isValidRememberBrowserDays(ac.request.RememberBrowserMaxDays) {
		return false
	}
	if !ac.Level1AuthCompleted || !ac.RememberBrowserSpent {
		return false
	}
	if s.UserID <= 0 || ac.UserID != s.UserID {
		return false
	}
	if s.SessionIdentifier == "" {
		return false
	}
	if s.ACRLevel != record.ACRLevel2Optional || ac.ACRLevel != record.ACRLevel2Optional {
		return false
	}
	if s.AuthMethods != canonicalRememberedBrowserMethods || ac.AuthMethods != canonicalRememberedBrowserMethods {
		return false
	}
	if !record.IsCanonicalRememberedBrowserManagementID(s.ManagementID) {
		return false
	}
	if s.PasswordVerifiedAt.IsZero() || s.AuthenticatedAt.IsZero() ||
		!sameAuthInstant(s.PasswordVerifiedAt, s.AuthenticatedAt) {
		return false
	}
	if ac.PasswordVerifiedAt == nil || ac.PasswordVerifiedAt.IsZero() ||
		!sameAuthInstant(*ac.PasswordVerifiedAt, s.PasswordVerifiedAt) {
		return false
	}
	if ac.AuthenticatedAt == nil || ac.AuthenticatedAt.IsZero() ||
		!sameAuthInstant(*ac.AuthenticatedAt, s.AuthenticatedAt) {
		return false
	}
	if s.AuthStateGeneration == nil || *s.AuthStateGeneration < 0 ||
		ac.PasswordAuthStateGeneration == nil || *ac.PasswordAuthStateGeneration != *s.AuthStateGeneration ||
		ac.AuthStateGeneration != *s.AuthStateGeneration {
		return false
	}
	if s.OTPConfigGeneration == nil || *s.OTPConfigGeneration < 0 ||
		ac.PasswordOTPConfigGeneration == nil || *ac.PasswordOTPConfigGeneration != *s.OTPConfigGeneration ||
		ac.OTPConfigGeneration == nil || *ac.OTPConfigGeneration != *s.OTPConfigGeneration {
		return false
	}
	return true
}

// ValidForCeiling reports whether o carries complete, internally consistent opt-in proof bounded
// by frozenMaxDays (#1172 decision 3).
func (o *RememberBrowserOptIn) ValidForCeiling(frozenMaxDays int) bool {
	if o == nil || o.OfferID == "" {
		return false
	}
	if !isValidRememberBrowserDays(frozenMaxDays) ||
		!isValidRememberBrowserDays(o.DisplayedDays) ||
		!isValidRememberBrowserDays(o.AcceptedDays) {
		return false
	}
	if o.DisplayedDays > frozenMaxDays || o.AcceptedDays > o.DisplayedDays || o.AcceptedDays > frozenMaxDays {
		return false
	}
	if o.ProofKind != RememberBrowserProofKindPasswordAndExistingTOTP {
		return false
	}
	if o.PasswordVerifiedAt.IsZero() || o.OTPVerifiedAt.IsZero() {
		return false
	}
	if o.OTPVerifiedAt.UTC().Before(o.PasswordVerifiedAt.UTC()) {
		return false
	}
	if o.AuthStateGeneration == nil || *o.AuthStateGeneration < 0 {
		return false
	}
	if o.OTPConfigGeneration == nil || *o.OTPConfigGeneration < 0 {
		return false
	}
	return true
}

// ValidForContext reports whether o is valid for ac's frozen ceiling and matches ac's fresh
// password proof instant and original password generations (#1172 decision 3).
func (o *RememberBrowserOptIn) ValidForContext(ac *AuthContext) bool {
	if ac == nil || !o.ValidForCeiling(ac.request.RememberBrowserMaxDays) {
		return false
	}
	if !ac.Level1AuthCompleted || ac.PasswordVerifiedAt == nil || ac.PasswordVerifiedAt.IsZero() {
		return false
	}
	if !ac.PasswordVerifiedAt.UTC().Equal(o.PasswordVerifiedAt.UTC()) {
		return false
	}
	if ac.PasswordAuthStateGeneration == nil || *ac.PasswordAuthStateGeneration != *o.AuthStateGeneration {
		return false
	}
	if ac.PasswordOTPConfigGeneration == nil || *ac.PasswordOTPConfigGeneration != *o.OTPConfigGeneration {
		return false
	}
	if ac.AuthStateGeneration != *o.AuthStateGeneration {
		return false
	}
	return true
}

// BoundedLifetimeDays computes min(frozenMaxDays, DisplayedDays, AcceptedDays, lockedCurrentDays),
// ensuring policy increases after display or acceptance can never outgrow what the user saw (#1172
// decision 3).
func (o *RememberBrowserOptIn) BoundedLifetimeDays(frozenMaxDays, lockedCurrentDays int) (int, bool) {
	if !o.ValidForCeiling(frozenMaxDays) || !isValidRememberBrowserDays(lockedCurrentDays) {
		return 0, false
	}
	return min(frozenMaxDays, o.DisplayedDays, o.AcceptedDays, lockedCurrentDays), true
}

func (o *RememberBrowserOptIn) clone() *RememberBrowserOptIn {
	if o == nil {
		return nil
	}
	copied := *o
	copied.PasswordVerifiedAt = o.PasswordVerifiedAt.UTC()
	copied.OTPVerifiedAt = o.OTPVerifiedAt.UTC()
	if o.AuthStateGeneration != nil {
		v := *o.AuthStateGeneration
		copied.AuthStateGeneration = &v
	}
	if o.OTPConfigGeneration != nil {
		v := *o.OTPConfigGeneration
		copied.OTPConfigGeneration = &v
	}
	return &copied
}

// NewRememberBrowserOptIn builds pending opt-in evidence from an active offer, bounded accepted
// days, trusted proof kind, verification instants, and the ceremony's original password
// generations (#1172 decision 3). Callers invoke this before leaving level2_otp (before
// RecordOTPVerified clears RememberBrowserOffer).
func (ac *AuthContext) NewRememberBrowserOptIn(acceptedDays int, proofKind RememberBrowserProofKind,
	otpVerifiedAt time.Time) (*RememberBrowserOptIn, bool) {

	if ac == nil || !ac.Level1AuthCompleted || ac.PasswordVerifiedAt == nil || ac.PasswordVerifiedAt.IsZero() {
		return nil, false
	}
	frozenMaxDays := ac.request.RememberBrowserMaxDays
	if !ac.RememberBrowserOffer.ValidForCeiling(frozenMaxDays) {
		return nil, false
	}
	if !isValidRememberBrowserDays(acceptedDays) {
		return nil, false
	}
	if proofKind != RememberBrowserProofKindPasswordAndExistingTOTP {
		return nil, false
	}
	if otpVerifiedAt.IsZero() || otpVerifiedAt.UTC().Before(ac.PasswordVerifiedAt.UTC()) {
		return nil, false
	}
	if ac.PasswordAuthStateGeneration == nil || *ac.PasswordAuthStateGeneration < 0 ||
		ac.AuthStateGeneration != *ac.PasswordAuthStateGeneration {
		return nil, false
	}
	if ac.PasswordOTPConfigGeneration == nil || *ac.PasswordOTPConfigGeneration < 0 {
		return nil, false
	}

	authGen := *ac.PasswordAuthStateGeneration
	otpGen := *ac.PasswordOTPConfigGeneration
	boundedAccepted := min(frozenMaxDays, ac.RememberBrowserOffer.DisplayedDays, acceptedDays)

	return &RememberBrowserOptIn{
		OfferID:             ac.RememberBrowserOffer.OfferID,
		DisplayedDays:       ac.RememberBrowserOffer.DisplayedDays,
		AcceptedDays:        boundedAccepted,
		ProofKind:           proofKind,
		PasswordVerifiedAt:  ac.PasswordVerifiedAt.UTC(),
		OTPVerifiedAt:       otpVerifiedAt.UTC(),
		AuthStateGeneration: &authGen,
		OTPConfigGeneration: &otpGen,
	}, true
}

// HasRememberedBrowserState reports whether ac participates in remembered-browser revision tracking
// or holds any remembered-browser attempt fields.
func (ac *AuthContext) HasRememberedBrowserState() bool {
	if ac == nil {
		return false
	}
	return ac.RememberBrowserRevision != "" ||
		ac.RememberBrowserOffer != nil ||
		ac.RememberBrowserOptIn != nil ||
		ac.RememberBrowserSkip != nil ||
		ac.RememberBrowserSpent ||
		ac.RememberBrowserSkipAttempted ||
		ac.RememberBrowserBoundSkip != nil
}

// rememberedBrowserWork classifies ac's active remembered-browser work kind and key, failing closed
// (ok == false) when more than one slot is populated or a populated slot lacks its required key.
func (ac *AuthContext) rememberedBrowserWork() (RememberBrowserWorkKind, string, bool) {
	if ac == nil {
		return "", "", false
	}
	count := 0
	if ac.RememberBrowserOffer != nil {
		count++
	}
	if ac.RememberBrowserOptIn != nil {
		count++
	}
	if ac.RememberBrowserSkip != nil {
		count++
	}
	if ac.RememberBrowserSpent {
		count++
	}
	if count == 0 {
		return RememberBrowserWorkNone, "", true
	}
	if count > 1 {
		return "", "", false
	}
	if ac.RememberBrowserBoundSkip != nil && !ac.RememberBrowserSpent {
		return "", "", false
	}
	if ac.RememberBrowserSkipAttempted && ac.RememberBrowserSkip != nil {
		return "", "", false
	}
	switch {
	case ac.RememberBrowserOffer != nil:
		if ac.RememberBrowserOffer.OfferID == "" || !isValidRememberBrowserDays(ac.RememberBrowserOffer.DisplayedDays) {
			return "", "", false
		}
		return RememberBrowserWorkOffer, ac.RememberBrowserOffer.OfferID, true
	case ac.RememberBrowserOptIn != nil:
		if ac.RememberBrowserOptIn.OfferID == "" {
			return "", "", false
		}
		return RememberBrowserWorkOptIn, ac.RememberBrowserOptIn.OfferID, true
	case ac.RememberBrowserSkip != nil:
		if !ac.RememberBrowserSkip.Valid() {
			return "", "", false
		}
		return RememberBrowserWorkSkip, ac.RememberBrowserSkip.AttemptID, true
	default:
		return RememberBrowserWorkSpent, "", true
	}
}

// RememberBrowserExpectation snapshots ac's current conditional-write precondition (ceremony ID,
// stage, remembered-browser kind, key, and revision). Returns (zero, false) when ac is nil, has no
// ceremony ID, stage, or revision, or carries inconsistent remembered-browser fields.
func (ac *AuthContext) RememberBrowserExpectation() (RememberBrowserExpectation, bool) {
	if ac == nil || ac.request.CeremonyID == "" || ac.AuthState == "" || ac.RememberBrowserRevision == "" {
		return RememberBrowserExpectation{}, false
	}
	kind, key, ok := ac.rememberedBrowserWork()
	if !ok {
		return RememberBrowserExpectation{}, false
	}
	return RememberBrowserExpectation{
		CeremonyID: ac.request.CeremonyID,
		Stage:      ac.AuthState,
		Kind:       kind,
		Key:        key,
		Revision:   ac.RememberBrowserRevision,
	}, true
}

func (e RememberBrowserExpectation) isValid() bool {
	if e.CeremonyID == "" || e.Stage == "" || e.Revision == "" {
		return false
	}
	switch e.Kind {
	case RememberBrowserWorkNone, RememberBrowserWorkSpent:
		return e.Key == ""
	case RememberBrowserWorkOffer, RememberBrowserWorkOptIn, RememberBrowserWorkSkip:
		return e.Key != ""
	default:
		return false
	}
}

func matchesRememberBrowserExpectation(fresh *AuthContext, expected RememberBrowserExpectation) bool {
	if fresh == nil || !expected.isValid() {
		return false
	}
	if !idMatches(fresh.request.CeremonyID, expected.CeremonyID) {
		return false
	}
	if fresh.AuthState != expected.Stage {
		return false
	}
	if fresh.RememberBrowserRevision == "" ||
		subtle.ConstantTimeCompare([]byte(fresh.RememberBrowserRevision), []byte(expected.Revision)) != 1 {
		return false
	}
	freshKind, freshKey, ok := fresh.rememberedBrowserWork()
	if !ok || freshKind != expected.Kind {
		return false
	}
	switch expected.Kind {
	case RememberBrowserWorkNone, RememberBrowserWorkSpent:
		return freshKey == ""
	case RememberBrowserWorkOffer, RememberBrowserWorkOptIn, RememberBrowserWorkSkip:
		return freshKey != "" && subtle.ConstantTimeCompare([]byte(freshKey), []byte(expected.Key)) == 1
	default:
		return false
	}
}

// ApplyConsumedRememberedBrowserWork updates ac in place to reflect a successful
// Store.ConsumeRememberedBrowserWork call: clears pending offer/opt-in/skip fields, marks the
// attempt spent, and sets RememberBrowserRevision to consumed.NextRevision so the winner's
// subsequent advance or fallback write carries the winning revision (#1172 decision 4).
func (ac *AuthContext) ApplyConsumedRememberedBrowserWork(consumed ConsumedRememberedBrowserWork) {
	ac.RememberBrowserOffer = nil
	ac.RememberBrowserOptIn = nil
	ac.RememberBrowserSkip = nil
	ac.RememberBrowserSpent = true
	ac.RememberBrowserRevision = consumed.NextRevision
}
