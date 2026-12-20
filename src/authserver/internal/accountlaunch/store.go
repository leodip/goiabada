package accountlaunch

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/sessionstore"
)

const (
	// flowIDBytes is the entropy of a browser-session launch/deletion flow identifier (256 bits).
	flowIDBytes = 32

	// MaxHeldLaunches bounds how many concurrent account-card launch contexts a browser session holds.
	MaxHeldLaunches = 8

	// LaunchLifetime is how long an active client-launched card context stays valid in the browser session.
	LaunchLifetime = 1 * time.Hour

	// MaxHeldDeleteProofs bounds how many concurrent flow-scoped deletion proofs a browser session holds.
	MaxHeldDeleteProofs = 8

	// DeleteProofLifetime is the hard 5-minute window for a flow-scoped Delete Account proof (#1275).
	DeleteProofLifetime = 5 * time.Minute
)

// browserSessionStore is the narrow conditional session-store port Store requires.
type browserSessionStore interface {
	Get(r *http.Request, name string) (*sessionstore.Session, error)
	ChangeAndSave(r *http.Request, w http.ResponseWriter, session *sessionstore.Session,
		change func(values map[string]any) error) error
}

// StoredLaunch is the active client-launched account-card context held in the browser session,
// keyed by FlowID.
type StoredLaunch struct {
	FlowID          string    `json:"flow_id"`
	Card            string    `json:"card,omitempty"`
	ClientID        string    `json:"client_id"`
	ExpectedSubject string    `json:"expected_subject"`
	ReturnTo        string    `json:"return_to"`
	State           string    `json:"state,omitempty"`
	StatePresent    bool      `json:"state_present,omitempty"`
	UILocales       string    `json:"ui_locales,omitempty"`
	SafeMode        bool      `json:"safe_mode,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// DeletionProof is a flow-scoped, single-use 5-minute confirmation proof for Delete Account.
type DeletionProof struct {
	FlowID              string    `json:"flow_id"`
	UserID              int64     `json:"user_id"`
	SessionIdentifier   string    `json:"session_identifier"`
	AuthStateGeneration int64     `json:"auth_state_generation"`
	VerifiedAt          time.Time `json:"verified_at"`
	ExpiresAt           time.Time `json:"expires_at"`
}

// Store persists active account-card launch contexts and flow-scoped Delete Account proofs inside
// the auth server's server-side browser session using conditional writes (ChangeAndSave).
type Store struct {
	sessionStore browserSessionStore
	sessionName  string
	now          func() time.Time
}

// NewStore creates a Store over sessionStore for sessionName (sessionkeys.AuthServerSessionName).
func NewStore(sessionStore browserSessionStore, sessionName string) *Store {
	return &Store{
		sessionStore: sessionStore,
		sessionName:  sessionName,
		now:          func() time.Time { return time.Now().UTC() },
	}
}

// NewFlowID generates a fresh 256-bit URL-safe base64 flow identifier.
func NewFlowID() (string, error) {
	raw := make([]byte, flowIDBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", errs.Wrap(err, "unable to generate account flow ID")
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// IsWellFormedFlowID reports whether id has the exact 256-bit unpadded base64url shape NewFlowID emits.
func IsWellFormedFlowID(id string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(id)
	return err == nil && len(decoded) == flowIDBytes
}

// SaveLaunch stores launch in the browser session under sessionkeys.AccountLaunches, replacing
// any prior entry with the same FlowID, pruning expired entries, and keeping at most MaxHeldLaunches.
func (s *Store) SaveLaunch(w http.ResponseWriter, r *http.Request, launch StoredLaunch) error {
	if !IsWellFormedFlowID(launch.FlowID) {
		return errs.New("account launch requires a well-formed flow ID")
	}
	now := s.now().UTC()
	if launch.CreatedAt.IsZero() {
		launch.CreatedAt = now
	}
	sess, err := s.sessionStore.Get(r, s.sessionName)
	if err != nil {
		return errs.Wrap(err, "unable to load browser session for account launch save")
	}
	return s.sessionStore.ChangeAndSave(r, w, sess, func(values map[string]any) error {
		entries := pruneLaunches(readLaunches(values), now)
		out := make([]StoredLaunch, 0, len(entries)+1)
		for _, e := range entries {
			if e.FlowID != launch.FlowID {
				out = append(out, e)
			}
		}
		out = append(out, launch)
		if len(out) > MaxHeldLaunches {
			out = out[len(out)-MaxHeldLaunches:]
		}
		return writeJSONKey(values, sessionkeys.AccountLaunches, out)
	})
}

// GetLaunch reads the active, non-expired launch context for flowID from the browser session, or
// returns (nil, nil) when absent, malformed, or expired.
func (s *Store) GetLaunch(r *http.Request, flowID string) (*StoredLaunch, error) {
	if !IsWellFormedFlowID(flowID) {
		return nil, nil
	}
	sess, err := s.sessionStore.Get(r, s.sessionName)
	if err != nil {
		return nil, errs.Wrap(err, "unable to load browser session for account launch read")
	}
	now := s.now().UTC()
	for _, entry := range pruneLaunches(readLaunches(sess.Values), now) {
		if entry.FlowID == flowID {
			cp := entry
			return &cp, nil
		}
	}
	return nil, nil
}

// DeleteLaunch removes the launch context for flowID from the browser session.
func (s *Store) DeleteLaunch(w http.ResponseWriter, r *http.Request, flowID string) error {
	if !IsWellFormedFlowID(flowID) {
		return nil
	}
	sess, err := s.sessionStore.Get(r, s.sessionName)
	if err != nil {
		return errs.Wrap(err, "unable to load browser session for account launch delete")
	}
	now := s.now().UTC()
	return s.sessionStore.ChangeAndSave(r, w, sess, func(values map[string]any) error {
		entries := pruneLaunches(readLaunches(values), now)
		out := make([]StoredLaunch, 0, len(entries))
		for _, e := range entries {
			if e.FlowID != flowID {
				out = append(out, e)
			}
		}
		if len(out) == 0 {
			delete(values, sessionkeys.AccountLaunches)
			return nil
		}
		return writeJSONKey(values, sessionkeys.AccountLaunches, out)
	})
}

// RecordDeletionProof records a flow-scoped 5-minute Delete Account fresh-authentication proof
// bound to (FlowID, UserID, SessionIdentifier, AuthStateGeneration).
func (s *Store) RecordDeletionProof(w http.ResponseWriter, r *http.Request, proof DeletionProof) error {
	if !IsWellFormedFlowID(proof.FlowID) {
		return errs.New("deletion proof requires a well-formed flow ID")
	}
	if proof.UserID <= 0 || proof.SessionIdentifier == "" {
		return errs.New("deletion proof requires user ID and session identifier")
	}
	now := s.now().UTC()
	if proof.VerifiedAt.IsZero() {
		proof.VerifiedAt = now
	}
	proof.ExpiresAt = proof.VerifiedAt.Add(DeleteProofLifetime)

	sess, err := s.sessionStore.Get(r, s.sessionName)
	if err != nil {
		return errs.Wrap(err, "unable to load browser session for deletion proof save")
	}
	return s.sessionStore.ChangeAndSave(r, w, sess, func(values map[string]any) error {
		entries := pruneDeleteProofs(readDeleteProofs(values), now)
		out := make([]DeletionProof, 0, len(entries)+1)
		for _, e := range entries {
			if e.FlowID != proof.FlowID {
				out = append(out, e)
			}
		}
		out = append(out, proof)
		if len(out) > MaxHeldDeleteProofs {
			out = out[len(out)-MaxHeldDeleteProofs:]
		}
		return writeJSONKey(values, sessionkeys.AccountDeleteProofs, out)
	})
}

// HasValidDeletionProof reports whether the browser session currently holds an unexpired Delete
// Account proof matching (flowID, userID, sessionIdentifier, authStateGeneration) without
// consuming it (used on card GET to decide whether fresh auth is still needed).
func (s *Store) HasValidDeletionProof(
	r *http.Request,
	flowID string,
	userID int64,
	sessionIdentifier string,
	authStateGeneration int64,
	now time.Time,
) (bool, error) {
	if !IsWellFormedFlowID(flowID) || userID <= 0 || sessionIdentifier == "" {
		return false, nil
	}
	if now.IsZero() {
		now = s.now().UTC()
	}
	sess, err := s.sessionStore.Get(r, s.sessionName)
	if err != nil {
		return false, errs.Wrap(err, "unable to load browser session for deletion proof read")
	}
	for _, entry := range pruneDeleteProofs(readDeleteProofs(sess.Values), now) {
		if deletionProofMatches(entry, flowID, userID, sessionIdentifier, authStateGeneration, now) {
			return true, nil
		}
	}
	return false, nil
}

// ConsumeDeletionProof atomically validates and removes the single-use Delete Account proof for
// (flowID, userID, sessionIdentifier, authStateGeneration) inside ChangeAndSave. Concurrent or
// repeated confirming POSTs see false once one call consumes it.
func (s *Store) ConsumeDeletionProof(
	w http.ResponseWriter,
	r *http.Request,
	flowID string,
	userID int64,
	sessionIdentifier string,
	authStateGeneration int64,
	now time.Time,
) (bool, error) {
	if !IsWellFormedFlowID(flowID) || userID <= 0 || sessionIdentifier == "" {
		return false, nil
	}
	if now.IsZero() {
		now = s.now().UTC()
	}
	sess, err := s.sessionStore.Get(r, s.sessionName)
	if err != nil {
		return false, errs.Wrap(err, "unable to load browser session for deletion proof consume")
	}
	var consumed bool
	err = s.sessionStore.ChangeAndSave(r, w, sess, func(values map[string]any) error {
		consumed = false
		entries := pruneDeleteProofs(readDeleteProofs(values), now)
		out := make([]DeletionProof, 0, len(entries))
		for _, entry := range entries {
			if !consumed && deletionProofMatches(entry, flowID, userID, sessionIdentifier, authStateGeneration, now) {
				consumed = true
				continue
			}
			out = append(out, entry)
		}
		if len(out) == 0 {
			delete(values, sessionkeys.AccountDeleteProofs)
			return nil
		}
		return writeJSONKey(values, sessionkeys.AccountDeleteProofs, out)
	})
	if err != nil {
		return false, err
	}
	return consumed, nil
}

func deletionProofMatches(
	entry DeletionProof,
	flowID string,
	userID int64,
	sessionIdentifier string,
	authStateGeneration int64,
	now time.Time,
) bool {
	if entry.FlowID != flowID {
		return false
	}
	if entry.UserID != userID || entry.SessionIdentifier != sessionIdentifier || entry.AuthStateGeneration != authStateGeneration {
		return false
	}
	if now.After(entry.ExpiresAt) {
		return false
	}
	return true
}

func readLaunches(values map[string]any) []StoredLaunch {
	raw, ok := values[sessionkeys.AccountLaunches].(string)
	if !ok || raw == "" {
		return nil
	}
	var entries []StoredLaunch
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return nil
	}
	return entries
}

func pruneLaunches(entries []StoredLaunch, now time.Time) []StoredLaunch {
	if len(entries) == 0 {
		return nil
	}
	out := make([]StoredLaunch, 0, len(entries))
	for _, entry := range entries {
		if entry.CreatedAt.IsZero() || now.Sub(entry.CreatedAt) > LaunchLifetime {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func readDeleteProofs(values map[string]any) []DeletionProof {
	raw, ok := values[sessionkeys.AccountDeleteProofs].(string)
	if !ok || raw == "" {
		return nil
	}
	var entries []DeletionProof
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return nil
	}
	return entries
}

func pruneDeleteProofs(entries []DeletionProof, now time.Time) []DeletionProof {
	if len(entries) == 0 {
		return nil
	}
	out := make([]DeletionProof, 0, len(entries))
	for _, entry := range entries {
		if entry.ExpiresAt.IsZero() || now.After(entry.ExpiresAt) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func writeJSONKey(values map[string]any, key string, v any) error {
	encoded, err := json.Marshal(v)
	if err != nil {
		return errs.Wrap(err, "unable to encode browser session entry")
	}
	values[key] = string(encoded)
	return nil
}
