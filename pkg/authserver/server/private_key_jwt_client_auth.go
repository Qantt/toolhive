// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// clientAssertionSigningAlgorithms are the algorithms a private_key_jwt
// client may register, which are the ones fosite verifies.
var clientAssertionSigningAlgorithms = func() []jose.SignatureAlgorithm {
	supported := servercrypto.SupportedClientKeyAlgorithms()
	algs := make([]jose.SignatureAlgorithm, len(supported))
	for i, alg := range supported {
		algs[i] = jose.SignatureAlgorithm(alg)
	}
	return algs
}()

// clientAssertionStore is the part of oauth2.Storage that the clock skew
// fallback uses to finish what the default strategy would have done. The store
// must be the clientAssertionExpiryStore, so that the marker it records gets the
// same retention as one the default strategy records.
type clientAssertionStore interface {
	GetClient(ctx context.Context, id string) (oauth2.Client, error)
	ClientAssertionJWTValid(ctx context.Context, clientID, jti string) error
	SetClientAssertionJWT(ctx context.Context, clientID, jti string, exp time.Time) error
}

type clientAssertionAudienceStrategy struct {
	next   oauth2.ClientAuthenticationStrategy
	issuer string
}

func newClientAssertionAudienceStrategy(
	next oauth2.ClientAuthenticationStrategy,
	issuer string,
) oauth2.ClientAuthenticationStrategy {
	return &clientAssertionAudienceStrategy{next: next, issuer: issuer}
}

func (s *clientAssertionAudienceStrategy) AuthMethodsSupported(ctx context.Context) []string {
	return s.next.AuthMethodsSupported(ctx)
}

func (s *clientAssertionAudienceStrategy) AuthenticateClient(
	ctx context.Context, r *http.Request, form url.Values, strategy oauth2.EndpointClientAuthStrategy,
) (oauth2.Client, string, error) {
	if !isPrivateKeyJWTRequest(form) {
		return s.next.AuthenticateClient(ctx, r, form, strategy)
	}
	if reason, err := checkClientAssertionAudience(form.Get("client_assertion"), s.issuer); err != nil {
		slog.Warn("refused client assertion", "reason", reason, "client_id", form.Get("client_id"))
		return nil, "", err
	}
	return s.next.AuthenticateClient(ctx, r, form, strategy)
}

type clientAssertionClockSkewStrategy struct {
	next              oauth2.ClientAuthenticationStrategy
	store             clientAssertionStore
	now               func() time.Time
	recoverTimeErrors bool
}

func newClientAssertionClockSkewStrategy(
	next oauth2.ClientAuthenticationStrategy,
	store clientAssertionStore,
	now func() time.Time,
	recoverTimeErrors bool,
) oauth2.ClientAuthenticationStrategy {
	return &clientAssertionClockSkewStrategy{
		next:              next,
		store:             store,
		now:               now,
		recoverTimeErrors: recoverTimeErrors,
	}
}

func (s *clientAssertionClockSkewStrategy) AuthMethodsSupported(ctx context.Context) []string {
	return s.next.AuthMethodsSupported(ctx)
}

func (s *clientAssertionClockSkewStrategy) AuthenticateClient(
	ctx context.Context, r *http.Request, form url.Values, strategy oauth2.EndpointClientAuthStrategy,
) (oauth2.Client, string, error) {
	if !isPrivateKeyJWTRequest(form) {
		return s.next.AuthenticateClient(ctx, r, form, strategy)
	}
	assertion := form.Get("client_assertion")

	client, method, err := s.next.AuthenticateClient(ctx, r, form, strategy)
	if err == nil {
		return client, method, nil
	}
	if !s.recoverTimeErrors || !isClientAssertionTimeError(err) {
		return client, method, err
	}
	recovered, recErr := recoverSkewedClientAssertion(ctx, s.store, form, assertion, s.now, err)
	if recErr != nil {
		return nil, "", recErr
	}
	return recovered, oauthproto.TokenEndpointAuthMethodPrivateKeyJWT, nil
}

func recoverSkewedClientAssertion(
	ctx context.Context,
	store clientAssertionStore,
	form url.Values,
	assertion string,
	now func() time.Time,
	providerErr error,
) (oauth2.Client, error) {
	clientID := form.Get("client_id")
	refuse := func(reason string, err error) (oauth2.Client, error) {
		slog.Debug("client assertion refused after clock skew check", "reason", reason, "client_id", clientID)
		return nil, err
	}

	claims, alg, ok := parseVerifiedClientAssertionClaims(assertion)
	if !ok {
		return refuse("claims unreadable", errClientAssertionUnreadable())
	}
	if clientID == "" {
		clientID = claims.Subject
	}
	if reason, refusalErr := checkClientAssertionIdentity(claims, clientID); reason != "" {
		return refuse(reason, refusalErr)
	}

	client, err := store.GetClient(ctx, clientID)
	if err != nil {
		return refuse("client lookup failed", oauth2.ErrInvalidClient.WithWrap(err).WithDebug(err.Error()))
	}
	if reason, refusalErr := checkClientAssertionAuthPolicy(client, alg); reason != "" {
		return refuse(reason, refusalErr)
	}
	if reason, refusalErr := checkClientAssertionTimes(claims, now(), providerErr); reason != "" {
		return refuse(reason, refusalErr)
	}

	if err := store.ClientAssertionJWTValid(ctx, clientID, claims.ID); err != nil {
		if errors.Is(err, oauth2.ErrJTIKnown) {
			return refuse("jti already used", oauth2.ErrInvalidClient.WithHint(
				"Claim 'jti' from 'client_assertion' MUST only be used once."))
		}
		return refuse("jti invalid", oauth2.ErrInvalidClient.WithHint(
			"The 'jti' claim of the 'client_assertion' is invalid."))
	}
	if clientAssertionTimesAcceptable(claims, now()) != assertionTimesOK {
		return refuse("time claims out of range after the jti check", providerErr)
	}
	if err := store.SetClientAssertionJWT(ctx, clientID, claims.ID, claims.Expiry.Time()); err != nil {
		return nil, err
	}
	return client, nil
}

// checkClientAssertionAuthPolicy verifies that client supports private_key_jwt
// and that the assertion's JWS alg matches any registered signing algorithm.
// Authelia validates JWT time claims before validating the JWS header's alg
// against token_endpoint_auth_signing_alg, so the clock-skew recovery path
// must enforce both checks itself.
func checkClientAssertionAuthPolicy(client oauth2.Client, alg string) (string, error) {
	authClient, ok := client.(oauth2.AuthenticationMethodClient)
	if !ok || authClient.GetTokenEndpointAuthMethod() != oauthproto.TokenEndpointAuthMethodPrivateKeyJWT {
		if ok && authClient.GetTokenEndpointAuthMethod() != "" {
			return "client no longer uses private_key_jwt", oauth2.ErrInvalidClient.WithHintf(
				"The requested OAuth 2.0 Client only supports client authentication method '%s', not 'private_key_jwt'.",
				authClient.GetTokenEndpointAuthMethod())
		}
		return "client no longer uses private_key_jwt", oauth2.ErrInvalidClient.WithHint(
			"The requested OAuth 2.0 Client does not support client authentication method 'private_key_jwt'.")
	}
	if expectedAlg := authClient.GetTokenEndpointAuthSigningAlg(); expectedAlg != "" && alg != expectedAlg {
		return "signing algorithm mismatch", oauth2.ErrInvalidClient.WithHintf(
			"The OAuth 2.0 Client enforces signing algorithm '%s' but the 'client_assertion' was signed with '%s'.",
			expectedAlg, alg)
	}
	return "", nil
}

// checkClientAssertionTimes judges the time claims before the jti is reserved,
// so a refused assertion does not burn a reservation. It returns a refusal
// reason and error, or an empty reason when the claims are fine. The store
// wrapper applies ValidateClientAssertionExp again when it records the marker.
func checkClientAssertionTimes(claims jwt.Claims, now time.Time, fositeErr error) (string, error) {
	switch clientAssertionTimesAcceptable(claims, now) {
	case assertionTimesNoExp:
		return "exp missing", ValidateClientAssertionExp(time.Time{}, now)
	case assertionTimesExpBeforeIAT:
		return "exp before iat", errClientAssertionExpBeforeIAT()
	case assertionTimesOutsideSkew:
		return "time claims out of range", fositeErr
	case assertionTimesOK:
	}
	if err := ValidateClientAssertionExp(claims.Expiry.Time(), now); err != nil {
		return "exp out of range", err
	}
	return "", nil
}

// errClientAssertionExpBeforeIAT is the refusal for an exp that is before iat.
func errClientAssertionExpBeforeIAT() error {
	return oauth2.ErrInvalidClient.WithHint("The 'client_assertion' must not have an 'exp' before its 'iat'.")
}

// errClientAssertionUnreadable is the refusal for claims that cannot be read.
func errClientAssertionUnreadable() error {
	return oauth2.ErrInvalidClient.WithHint("The 'client_assertion' claims could not be read.")
}

// checkClientAssertionIdentity checks iss, sub and jti against what fosite
// requires. aud is checked before fosite runs, by checkClientAssertionAudience.
// It returns a refusal reason and error, or an empty reason when the claims are
// fine.
func checkClientAssertionIdentity(claims jwt.Claims, clientID string) (string, error) {
	if clientID == "" || claims.Issuer != clientID {
		return "iss does not match the client", oauth2.ErrInvalidClient.WithHint(
			"Claim 'iss' from 'client_assertion' must match the 'client_id' of the OAuth 2.0 Client.")
	}
	if claims.Subject != clientID {
		return "sub does not match the client", oauth2.ErrInvalidClient.WithHint(
			"Claim 'sub' from 'client_assertion' must match the 'client_id' of the OAuth 2.0 Client.")
	}
	if claims.ID == "" {
		return "jti missing", oauth2.ErrInvalidClient.WithHint(
			"Claim 'jti' from 'client_assertion' must be set but is not.")
	}
	return "", nil
}

// errClientAssertionAudience is the refusal for an aud that is not the issuer
// and nothing else.
func errClientAssertionAudience(issuer string) error {
	return oauth2.ErrInvalidClient.WithHintf(
		"Claim 'audience' from 'client_assertion' must hold only the authorization server's issuer '%s'.", issuer)
}

// checkClientAssertionAudience refuses an assertion that cannot be read, or
// whose aud is not issuer and nothing else. aud may be the issuer as a string
// or as a one-element array. The raw claim is read, so that a missing, null or
// non-string aud is refused rather than read as empty. It returns a refusal
// reason and error, or an empty reason when the aud is fine. The signature is
// not verified, so the result may only refuse.
func checkClientAssertionAudience(assertion, issuer string) (string, error) {
	token, err := jwt.ParseSigned(assertion, clientAssertionSigningAlgorithms)
	if err != nil {
		return "claims unreadable", errClientAssertionUnreadable()
	}
	var claims struct {
		Audience json.RawMessage `json:"aud"`
	}
	if token.UnsafeClaimsWithoutVerification(&claims) != nil {
		return "claims unreadable", errClientAssertionUnreadable()
	}
	aud, ok := soleAudience(claims.Audience)
	if !ok || aud == "" || aud != issuer {
		return "audience is not the issuer alone", errClientAssertionAudience(issuer)
	}
	return "", nil
}

// soleAudience returns the only value of a raw aud claim, which may be a
// string or an array of strings. ok is false when aud is missing, is not a
// string or an array of strings, or does not hold exactly one value.
func soleAudience(raw json.RawMessage) (aud string, ok bool) {
	if json.Unmarshal(raw, &aud) == nil {
		return aud, true
	}
	var auds []string
	if json.Unmarshal(raw, &auds) != nil || len(auds) != 1 {
		return "", false
	}
	return auds[0], true
}

// parseVerifiedClientAssertionClaims reads the claims of an assertion without
// verifying the signature. Callers only pass assertions that fosite has
// already verified. A check on claims that were not verified, which may only
// refuse, belongs in checkClientAssertionAudience instead.
func parseVerifiedClientAssertionClaims(assertion string) (jwt.Claims, string, bool) {
	var claims jwt.Claims
	parsed, err := jwt.ParseSigned(assertion, clientAssertionSigningAlgorithms)
	if err != nil || len(parsed.Headers) == 0 || parsed.UnsafeClaimsWithoutVerification(&claims) != nil {
		return jwt.Claims{}, "", false
	}
	return claims, parsed.Headers[0].Algorithm, true
}

// assertionTimesVerdict is the result of clientAssertionTimesAcceptable.
type assertionTimesVerdict int

const (
	assertionTimesOK assertionTimesVerdict = iota
	// assertionTimesNoExp means exp is missing or not positive.
	assertionTimesNoExp
	// assertionTimesExpBeforeIAT means exp is before iat.
	assertionTimesExpBeforeIAT
	// assertionTimesOutsideSkew means exp, iat or nbf is beyond the margin.
	assertionTimesOutsideSkew
)

// clientAssertionTimesAcceptable applies the exp, iat and nbf margins. exp
// must be positive and not before iat. A non-positive iat or nbf counts as
// absent, like in fosite. It compares whole seconds, like fosite, and never
// adds to a claim, so a huge claim cannot overflow. A claim outside the margin
// is reported before the exp and iat order. How far exp may be ahead of now is
// not judged here but in ValidateClientAssertionExp.
func clientAssertionTimesAcceptable(claims jwt.Claims, now time.Time) assertionTimesVerdict {
	if claims.Expiry == nil {
		return assertionTimesNoExp
	}
	nowSec := now.Unix()
	skewSec := int64(clientAssertionClockSkew / time.Second)

	exp := claims.Expiry.Time().Unix()
	if exp <= 0 {
		return assertionTimesNoExp
	}
	if exp <= nowSec-skewSec {
		return assertionTimesOutsideSkew
	}

	if claims.IssuedAt != nil && claims.IssuedAt.Time().Unix() > 0 {
		iat := claims.IssuedAt.Time().Unix()
		if iat > nowSec+skewSec {
			return assertionTimesOutsideSkew
		}
		if exp < iat {
			return assertionTimesExpBeforeIAT
		}
	}
	if claims.NotBefore != nil && claims.NotBefore.Time().Unix() > nowSec+skewSec {
		return assertionTimesOutsideSkew
	}
	return assertionTimesOK
}
