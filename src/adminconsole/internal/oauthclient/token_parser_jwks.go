package oauthclient

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/adminconsole/internal/noredirect"
	"github.com/leodip/goiabada/adminconsole/internal/upstreammetrics"
	"github.com/leodip/goiabada/core/boundedread"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/oauth"
)

// ErrForeignToken marks an ID token that verified against the auth server's published keys but
// names another issuer or another audience than this console's: its iss is not the expected
// issuer, or its aud is not exactly the console's client identifier. It is wrapped into every
// such failure and nothing else, and only once the signature has verified, since an unverifiable
// token says nothing about who issued it. Callers match it with errors.Is: a foreign session is
// ended rather than refreshed, which is how every other signed-in administrator leaves when the
// issuer setting changes (#427).
var ErrForeignToken = errors.New("the id token was issued by another issuer or for another audience")

// ErrMissingSubject marks an ID token whose signature, issuer, and audience verified but whose
// sub claim is absent, non-string, or empty. Callers match it with errors.Is: subject-bound
// step-up callbacks render the localized 400 same-account refusal rather than a 500 (#1171
// decision 5), while ordinary sign-in still treats it as an unverified token response.
var ErrMissingSubject = errors.New("the id token carries no verified subject")

// issuerReader answers the issuer the console expects, per request: the auth server's Issuer
// setting as the request's settings snapshot holds it.
type issuerReader interface {
	Issuer(ctx context.Context) string
}

// jwksMaxAge is how long a fetched JWKS answers for the keys it holds. OIDC Core 10.1.1 asks a
// verifier only to "go back to the jwks_uri location to re-retrieve the keys when it sees an
// unfamiliar kid value", and the auth server publishes its next key before signing with it, so
// that rule alone never shows a running console that a key it cached has been removed: it kept
// verifying the stored ID tokens a removed key had signed until a restart, or the second
// rotation after its last fetch. Bounding the age means a removed key stops verifying within
// this long, and the session whose ID token it signed is signed out on its next request. The
// section neither requires nor forbids a bound; ten minutes is panva/jose's default (#427).
const jwksMaxAge = 10 * time.Minute

// JWKSTokenParser validates tokens using the auth server JWKS endpoint.
// It does not rely on any database and is suitable for the admin console.
type JWKSTokenParser struct {
	jwksURL    string
	httpClient *http.Client
	clientID   string
	issuer     issuerReader
	now        func() time.Time

	// fetchMu is held across a fetch of /certs, so the requests that find the cache wanting at
	// the same moment make one fetch between them rather than one each.
	fetchMu sync.Mutex

	mu         sync.RWMutex
	cachedJWKS publishedKeys
	fetchedAt  time.Time
	// generation counts the fetches that replaced cachedJWKS; it is how a request that waited
	// on fetchMu tells that the fetch it was waiting for has already happened.
	generation uint64
}

// ParserOption configures a JWKSTokenParser beyond what NewJWKSTokenParser requires.
type ParserOption func(*JWKSTokenParser)

// WithClock replaces the clock the parser measures its cached JWKS's age by, so a test can move
// past the age without waiting for it.
func WithClock(now func() time.Time) ParserOption {
	return func(tp *JWKSTokenParser) { tp.now = now }
}

// NewJWKSTokenParser creates a JWKS-based token parser. The baseURL should be the
// reachable base URL for the auth server (InternalBaseURL if set, otherwise BaseURL).
// clientID is the console's client identifier, the one audience an ID token may name, and
// issuer answers the issuer an ID token must name. Every fetch of /certs is recorded by upstream
// under the jwks target, through a copy of httpClient, which the token client shares (#400
// decision 6).
func NewJWKSTokenParser(baseURL string, httpClient *http.Client, upstream *upstreammetrics.Recorder, clientID string, issuer issuerReader, opts ...ParserOption) *JWKSTokenParser {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: TokenExchangeTimeout}
	}
	tp := &JWKSTokenParser{
		jwksURL:    strings.TrimRight(baseURL, "/") + "/certs",
		httpClient: noredirect.Client(upstream.Client(upstreammetrics.JWKS, httpClient)),
		clientID:   clientID,
		issuer:     issuer,
		now:        time.Now,
	}
	for _, opt := range opts {
		opt(tp)
	}
	return tp
}

// DecodeAndValidateSignInResponse accepts the token response that completes a sign-in. It
// requires an access token (RFC 6749 section 5.1: access_token "REQUIRED") and an ID token
// (OIDC Core 3.1.3.3), verifies the ID token as verifyIDToken does with its expiry, and then
// checks the nonce: OIDC Core 3.1.3.7 step 11, "If a nonce value was sent in the Authentication
// Request, a nonce Claim MUST be present and its value checked". The console always sends one,
// so an empty expected nonce is refused rather than skipping the check. The claim must be
// nonceHash of the raw value the session kept, the scheme OIDC Core 15.5.2 describes. Only the
// ID token is decoded; the access and refresh tokens are carried as the strings they arrived as.
func (tp *JWKSTokenParser) DecodeAndValidateSignInResponse(ctx context.Context, tokenResponse *oauth.TokenResponse, nonce string) (*JWTInfo, error) {
	if tokenResponse == nil {
		return nil, errs.New("there is no token response")
	}
	if tokenResponse.AccessToken == "" {
		return nil, errs.New("the token response carries no access token")
	}
	if tokenResponse.IDToken == "" {
		return nil, errs.New("the token response carries no id token")
	}

	idToken, err := tp.verifyIDToken(ctx, tokenResponse.IDToken, true)
	if err != nil {
		return nil, err
	}

	if nonce == "" {
		return nil, errs.New("there is no nonce to check the id token against")
	}
	claim, ok := idToken.Claims["nonce"].(string)
	if !ok {
		return nil, errs.New("the id token carries no nonce")
	}
	expected := nonceHash(nonce)
	// The claim travels in the authorize URL before it comes back here, so it is no secret
	// and plain equality is enough.
	if claim != expected {
		return nil, errs.New("the id token's nonce is not the one this sign-in sent")
	}

	return &JWTInfo{TokenResponse: *tokenResponse, IDToken: idToken}, nil
}

// DecodeAndValidateRefreshResponse accepts the token response to a refresh grant. previous is
// the stored ID token, which verified on this same request. A response with no ID token keeps
// previous, since OIDC Core 12.2 says a refresh response "might not contain an id_token"; the
// returned response then carries previous as its id_token and the argument is not changed.
// Otherwise the new ID token is verified with its expiry and compared with previous under OIDC
// Core 12.2, which requires the same iss, sub and aud and, when both carry one, the same
// auth_time; lets a refreshed ID token omit nonce, which it "SHOULD NOT have", but not change
// it; and requires iat not to go backwards. An iss that differs from previous is
// ErrForeignToken; every other mismatch is not, because a different user or sign-in time in a
// refresh is something someone must look at rather than a changed setting.
func (tp *JWKSTokenParser) DecodeAndValidateRefreshResponse(ctx context.Context, tokenResponse *oauth.TokenResponse, previous *oauth.JWTToken) (*JWTInfo, error) {
	if tokenResponse == nil {
		return nil, errs.New("there is no token response")
	}
	if previous == nil {
		return nil, errs.New("there is no previous id token to compare the refreshed one with")
	}
	if tokenResponse.AccessToken == "" {
		return nil, errs.New("the token response carries no access token")
	}

	if tokenResponse.IDToken == "" {
		kept := *tokenResponse
		kept.IDToken = previous.TokenBase64
		return &JWTInfo{TokenResponse: kept, IDToken: previous}, nil
	}

	idToken, err := tp.verifyIDToken(ctx, tokenResponse.IDToken, true)
	if err != nil {
		return nil, err
	}
	if err := sameAuthentication(previous, idToken); err != nil {
		return nil, err
	}

	return &JWTInfo{TokenResponse: *tokenResponse, IDToken: idToken}, nil
}

// DecodeAndValidateStoredIDToken re-verifies the ID token a session holds, on every request:
// everything verifyIDToken checks but its expiry. OIDC Core 3.1.3.7 step 9's expiry governs
// accepting the token from a token response, which happens at sign-in and on every refresh; the
// console session's length is the refresh cycle and the session store's own lifetimes, not the
// ID token's, which a refresh may leave unrenewed (OIDC Core 12.2).
func (tp *JWKSTokenParser) DecodeAndValidateStoredIDToken(ctx context.Context, raw string) (*oauth.JWTToken, error) {
	return tp.verifyIDToken(ctx, raw, false)
}

// verifyIDToken is the one check every ID token the console accepts goes through, in this
// order: the structure oauth.CheckJWTStructure requires, checked before any key is fetched; RS256
// and a signature under a published key fit to verify it (usableSigningKey, jwkToRSAPublicKey);
// iss equal to the expected issuer (OIDC Core 3.1.3.7 step 2); aud exactly the console's client
// identifier (step 3); sub and iat present and well formed (OIDC Core 1.0 section 2); and, when
// acceptingFromResponse, exp required and exp and nbf honoured (step 9).
//
// A token the structural check refuses is answered as golang-jwt answers a malformed one, marked
// jwt.ErrTokenMalformed: the library tolerates invalid UTF-8, a crit header it does not understand
// and a nested JWT's cty, which the compact serialization does not (#709).
//
// The iss and aud checks are written here rather than asked of golang-jwt's WithIssuer and
// WithAudience: WithAudience accepts an aud that merely contains the client, which step 3
// forbids ("MUST be rejected if ... it contains additional audiences not trusted by the
// Client"), and a missing iss or aud there shares its sentinel with a missing exp, so a caller
// could not tell a foreign token from an expired one. Both are decided after the signature,
// because an unverifiable token is evidence of nothing, and before the expiry, because a token
// that is both foreign and expired must be reported as foreign: that is the answer callers
// branch on, and moving the expiry first would report such a token as merely expired (#427).
func (tp *JWKSTokenParser) verifyIDToken(ctx context.Context, raw string, acceptingFromResponse bool) (*oauth.JWTToken, error) {
	if raw == "" {
		return nil, errs.New("the id token is empty")
	}

	if err := oauth.CheckJWTStructure(raw); err != nil {
		return nil, errs.Errorf("the id token is malformed: %w: %w", jwt.ErrTokenMalformed, err)
	}

	claims := jwt.MapClaims{}
	if _, err := jwt.ParseWithClaims(raw, claims, tp.keyFunc(ctx),
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithoutClaimsValidation(),
	); err != nil {
		return nil, errs.Wrap(err, "unable to verify the id token's signature")
	}

	expectedIssuer := tp.issuer.Issuer(ctx)
	if expectedIssuer == "" {
		// A configuration fault, not evidence about the token, so not foreign.
		return nil, errs.New("there is no expected issuer to check the id token against")
	}
	iss, err := claims.GetIssuer()
	if err != nil {
		return nil, errs.Wrapf(ErrForeignToken, "the id token's iss is unreadable (%v)", err)
	}
	if iss != expectedIssuer {
		return nil, errs.Wrapf(ErrForeignToken, "the id token's iss %q is not the expected %q", iss, expectedIssuer)
	}

	aud, err := claims.GetAudience()
	if err != nil {
		return nil, errs.Wrapf(ErrForeignToken, "the id token's aud is unreadable (%v)", err)
	}
	if len(aud) == 0 {
		return nil, errs.Wrap(ErrForeignToken, "the id token names no audience")
	}
	for _, a := range aud {
		if a != tp.clientID {
			return nil, errs.Wrapf(ErrForeignToken, "the id token's aud %q is not exactly %q", []string(aud), tp.clientID)
		}
	}

	if err := checkSubjectAndIssuedAt(claims); err != nil {
		return nil, err
	}

	if acceptingFromResponse {
		if err := jwt.NewValidator(jwt.WithExpirationRequired()).Validate(claims); err != nil {
			return nil, errs.Wrap(err, "the id token is outside its validity period")
		}
	}

	return &oauth.JWTToken{TokenBase64: raw, Claims: claims}, nil
}

// maxSubjectLength is OIDC Core 1.0 section 2's bound on sub: it "MUST NOT exceed 255 ASCII
// characters in length".
const maxSubjectLength = 255

// checkSubjectAndIssuedAt refuses an ID token without the two claims OIDC Core 1.0 section 2 makes
// REQUIRED that the other checks do not read: sub, a case-sensitive string, here also non-empty and
// at most maxSubjectLength characters, and iat, a JSON number (#709 finding 5). Neither refusal is
// foreign: the token names this issuer and this console, and is wrong in itself.
func checkSubjectAndIssuedAt(claims jwt.MapClaims) error {
	sub, ok := claims["sub"].(string)
	if !ok {
		return errs.Wrap(ErrMissingSubject, "the id token's sub is absent or not a string")
	}
	if sub == "" {
		return errs.Wrap(ErrMissingSubject, "the id token's sub is empty")
	}
	if utf8.RuneCountInString(sub) > maxSubjectLength {
		return errs.Errorf("the id token's sub is longer than %d characters", maxSubjectLength)
	}
	// Claims decoded from JSON hold every number as a float64.
	if _, ok := claims["iat"].(float64); !ok {
		return errs.New("the id token's iat is absent or not a number")
	}
	return nil
}

// sameAuthentication is OIDC Core 12.2's comparison of a refreshed ID token with the one it
// replaces.
func sameAuthentication(previous, refreshed *oauth.JWTToken) error {
	if previous.StringClaim("iss") != refreshed.StringClaim("iss") {
		return errs.Wrap(ErrForeignToken, "the refreshed id token's iss differs from the previous one's")
	}
	if previous.StringClaim("sub") != refreshed.StringClaim("sub") {
		return errs.New("the refreshed id token's sub differs from the previous one's")
	}
	if !sameAudience(previous, refreshed) {
		return errs.New("the refreshed id token's aud differs from the previous one's")
	}

	_, previousHasAuthTime := previous.Claims["auth_time"]
	_, refreshedHasAuthTime := refreshed.Claims["auth_time"]
	if previousHasAuthTime && refreshedHasAuthTime {
		previousAuthTime, previousOk := previous.IntClaim("auth_time")
		refreshedAuthTime, refreshedOk := refreshed.IntClaim("auth_time")
		if !previousOk || !refreshedOk || previousAuthTime != refreshedAuthTime {
			return errs.New("the refreshed id token's auth_time differs from the previous one's")
		}
	}

	if _, refreshedHasNonce := refreshed.Claims["nonce"]; refreshedHasNonce {
		refreshedNonce, refreshedOk := refreshed.Claims["nonce"].(string)
		previousNonce, previousOk := previous.Claims["nonce"].(string)
		if !refreshedOk || !previousOk || refreshedNonce != previousNonce {
			return errs.New("the refreshed id token's nonce differs from the previous one's")
		}
	}

	if previousIat, ok := previous.IntClaim("iat"); ok {
		refreshedIat, refreshedOk := refreshed.IntClaim("iat")
		if !refreshedOk || refreshedIat < previousIat {
			return errs.New("the refreshed id token's iat is missing or earlier than the previous one's")
		}
	}

	return nil
}

// sameAudience compares the two tokens' aud values as sets, so the string and the one-element
// array spellings of one audience are equal.
func sameAudience(previous, refreshed *oauth.JWTToken) bool {
	previousAud, previousErr := previous.Claims.GetAudience()
	refreshedAud, refreshedErr := refreshed.Claims.GetAudience()
	if previousErr != nil || refreshedErr != nil {
		return false
	}
	previousSet := make(map[string]bool, len(previousAud))
	for _, a := range previousAud {
		previousSet[a] = true
	}
	refreshedSet := make(map[string]bool, len(refreshedAud))
	for _, a := range refreshedAud {
		if !previousSet[a] {
			return false
		}
		refreshedSet[a] = true
	}
	return len(previousSet) == len(refreshedSet)
}

// keyFunc finds the published key a token's kid names. The cached JWKS answers while it is
// younger than jwksMaxAge and holds the kid; otherwise /certs is fetched and the cache asked
// again, so an unfamiliar kid (OIDC Core 10.1.1) and a cache past its age both reach the auth
// server. A fetch that fails refuses the token rather than falling back to the cache it was
// meant to replace, since a cache past its age is exactly the one that may still hold a removed
// key; panva/jose fails a check whose reload failed the same way (#427).
//
// ceiling: a failed signature does not refetch, so were the auth server to publish new key
// material under a kid already cached, tokens under the new material would be refused and
// tokens under the old accepted until the cache's age lapsed. Revisit when a kid can be reused:
// signingkeys.NewKeyPair gives every key pair a fresh UUID today.
func (tp *JWKSTokenParser) keyFunc(ctx context.Context) jwt.Keyfunc {
	return func(t *jwt.Token) (interface{}, error) {
		kid, _ := t.Header["kid"].(string)
		generation, fresh := tp.cacheState()
		if fresh {
			if pub := tp.getPublicKeyFromCache(kid); pub != nil {
				return pub, nil
			}
		}
		if err := tp.refreshJWKSSince(ctx, generation); err != nil {
			return nil, err
		}
		if pub := tp.getPublicKeyFromCache(kid); pub != nil {
			return pub, nil
		}
		return nil, errs.New("public key not found for token kid")
	}
}

// cacheState answers the generation of the cached JWKS and whether it is younger than
// jwksMaxAge. A parser that has never fetched has a zero fetchedAt, which is never fresh.
func (tp *JWKSTokenParser) cacheState() (generation uint64, fresh bool) {
	tp.mu.RLock()
	defer tp.mu.RUnlock()
	return tp.generation, tp.now().Sub(tp.fetchedAt) < jwksMaxAge
}

// refreshJWKSSince fetches /certs unless the cache has been replaced since the caller found it
// wanting at generation seen: a request that waited on fetchMu behind another request's fetch
// uses that fetch rather than making its own.
func (tp *JWKSTokenParser) refreshJWKSSince(ctx context.Context, seen uint64) error {
	tp.fetchMu.Lock()
	defer tp.fetchMu.Unlock()

	tp.mu.RLock()
	replaced := tp.generation != seen
	tp.mu.RUnlock()
	if replaced {
		return nil
	}
	return tp.refreshJWKS(ctx)
}

// getPublicKeyFromCache answers the cached key kid names, or for a token without a kid the JWKS's
// only key, when that key is fit to verify an ID token: usableSigningKey and jwkToRSAPublicKey both
// accept it. Otherwise it answers nil.
func (tp *JWKSTokenParser) getPublicKeyFromCache(kid string) *rsa.PublicKey {
	tp.mu.RLock()
	defer tp.mu.RUnlock()
	if kid == "" {
		// If no kid, attempt current key if single
		if len(tp.cachedJWKS.Keys) == 1 {
			return verificationKey(tp.cachedJWKS.Keys[0])
		}
		return nil
	}
	for _, k := range tp.cachedJWKS.Keys {
		if k.Kid == kid {
			if pub := verificationKey(k); pub != nil {
				return pub
			}
		}
	}
	return nil
}

// publishedKeys is the auth server's JWKS as the console reads it: each key with what its use and
// alg members, as the document carries them, say about verifying an ID token.
type publishedKeys struct {
	Keys []publishedKey
}

// publishedKey is one key of the JWKS: its members, and whether its use and alg allow it to
// verify an ID token (usableSigningKey), judged from the document's own members, since oauth.JWK
// holds each as a string and so reads an empty or null member as an absent one.
type publishedKey struct {
	oauth.JWK
	signing bool
}

// decodeJWKS reads a JWKS document into its keys. A document that is not a JSON object with a keys
// array, or a key that is not a JSON object, is an error. A key whose members are not the strings
// oauth.JWK holds is kept, under the kid it names, and never used.
func decodeJWKS(document []byte) (publishedKeys, error) {
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(document, &raw); err != nil {
		return publishedKeys{}, err
	}
	keys := make([]publishedKey, 0, len(raw.Keys))
	for _, member := range raw.Keys {
		var members map[string]json.RawMessage
		if err := json.Unmarshal(member, &members); err != nil {
			return publishedKeys{}, err
		}
		var jwk oauth.JWK
		// A member of another type fails the decode after every other member is read.
		fits := json.Unmarshal(member, &jwk) == nil
		keys = append(keys, publishedKey{JWK: jwk, signing: fits && usableSigningKey(members)})
	}
	return publishedKeys{Keys: keys}, nil
}

// verificationKey is k as an RSA public key when k may verify an ID token's RS256 signature, and
// nil otherwise.
func verificationKey(k publishedKey) *rsa.PublicKey {
	if !k.signing {
		return nil
	}
	pub, err := jwkToRSAPublicKey(k.JWK)
	if err != nil {
		return nil
	}
	return pub
}

// usableSigningKey reports whether a JWK's members, read by their exact names, allow it to verify
// an ID token: a use present and not the string sig, or an alg present and not the string RS256,
// the one algorithm the console accepts, rules the key out (OIDC Core 1.0 section 10.1: "The key
// usage of the respective keys MUST support signing"; RFC 7517 sections 4.2 and 4.4). Present means
// present with any value: an empty string, a JSON null or any other JSON value is not sig or RS256,
// and is not an absent member either (#709 finding 7). Both values compare case-sensitively, as RFC
// 7517 has them, and so do the member names, so a USE member is another member and not use.
func usableSigningKey(members map[string]json.RawMessage) bool {
	return memberAbsentOr(members, "use", "sig") && memberAbsentOr(members, "alg", jwt.SigningMethodRS256.Alg())
}

// memberAbsentOr reports whether the named member is absent, or present as exactly the JSON string
// want.
func memberAbsentOr(members map[string]json.RawMessage, name, want string) bool {
	raw, present := members[name]
	if !present {
		return true
	}
	var value string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
		return false
	}
	return value == want
}

func (tp *JWKSTokenParser) refreshJWKS(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tp.jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := tp.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		slog.ErrorContext(ctx, "unable to fetch the jwks document", "status", resp.StatusCode)
		return errs.New("failed to fetch JWKS")
	}
	// Bounded like every other read the admin console makes of the auth server. The request
	// keeps its own context rather than a detached one: fetching /certs is an idempotent read
	// of a document the server holds no state for, so abandoning it when the browser goes
	// away loses nothing (#338).
	//
	// Read whole and then unmarshalled, rather than decoded off the wire through a
	// LimitReader. json.Decoder stops at the first complete value, so a document cut at the
	// ceiling that happened to be balanced would decode with keys missing and this would
	// cache a JWKS short of the key the next token needs, with nothing saying so. An overrun
	// is refused instead, and the cache below is left as it was (#386 decision 4).
	body, err := boundedread.Read(resp.Body, MaxTokenResponseBytes)
	if err != nil {
		return err
	}
	jwks, err := decodeJWKS(body)
	if err != nil {
		return err
	}
	tp.mu.Lock()
	tp.cachedJWKS = jwks
	tp.fetchedAt = tp.now()
	tp.generation++
	tp.mu.Unlock()
	return nil
}

// minRSAModulusBits is RFC 7518 section 3.3's floor for an RS256 key: "A key of size 2048 bits or
// larger MUST be used with these algorithms." The auth server generates 4096-bit keys.
const minRSAModulusBits = 2048

// maxRSAExponentBytes bounds the exponent's encoding, so it is never folded into an int unbounded.
// Four bytes hold every exponent crypto/rsa accepts, which stops at 2^31 - 1, and 65537 needs three.
const maxRSAExponentBytes = 4

// jwkToRSAPublicKey builds the RSA public key an RSA JWK describes, refusing one too weak or
// malformed to verify with (#709 finding 6): a modulus under minRSAModulusBits, and an exponent
// longer than maxRSAExponentBytes, even, or below 3, which RFC 8017 section 3.1 requires it not to
// be (3 <= e <= n - 1, and an RSA exponent is odd).
func jwkToRSAPublicKey(j oauth.JWK) (*rsa.PublicKey, error) {
	if j.Kty != "RSA" {
		return nil, errs.New("unsupported JWK kty")
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(j.N)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(j.E)
	if err != nil {
		return nil, err
	}
	n := new(big.Int).SetBytes(nBytes)
	if n.BitLen() < minRSAModulusBits {
		return nil, errs.Errorf("the JWK's modulus is %d bits, under %d", n.BitLen(), minRSAModulusBits)
	}
	if len(eBytes) > maxRSAExponentBytes {
		return nil, errs.Errorf("the JWK's exponent is %d bytes, over %d", len(eBytes), maxRSAExponentBytes)
	}
	var eInt int
	for _, b := range eBytes {
		eInt = eInt<<8 + int(b)
	}
	if eInt < 3 || eInt%2 == 0 {
		return nil, errs.Errorf("the JWK's exponent %d is below 3 or even", eInt)
	}
	pub := &rsa.PublicKey{
		N: n,
		E: eInt,
	}
	return pub, nil
}
