// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/token/jwt"
)

// privateKeyJWTAssertionType is the client_assertion_type for private_key_jwt
// client authentication (RFC 7523 section 2.2).
const privateKeyJWTAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// isPrivateKeyJWTRequest reports whether form asks for private_key_jwt client
// authentication with a client_assertion. A request that sets only the type
// is left to fosite, which refuses it as invalid_request.
func isPrivateKeyJWTRequest(form url.Values) bool {
	return form.Get("client_assertion_type") == privateKeyJWTAssertionType && form.Get("client_assertion") != ""
}

// clientAssertionClaimErrors are the messages of the claim validation errors
// that fosite returns unwrapped, as plain errors, when it parses a client
// assertion (see fosite/token/jwt MapClaims.Valid). fosite returns the bare
// errors.New value and drops the ValidationError flags, so there is nothing
// typed to match. TestClientAssertionErrorStrategy runs real fosite, so a
// changed message fails that test on upgrade.
var clientAssertionClaimErrors = map[string]struct{}{
	"Token is expired":         {},
	"Token used before issued": {},
	"Token is not valid yet":   {},
}

type clientAssertionStoreFailureKey struct{}

type clientAssertionStoreFailure struct{ err error }

// RecordClientAssertionStoreFailure lets a storage backend report that it could
// not check or record a client assertion's jti for a reason other than a replay.
// fosite discards the error ClientAssertionJWTValid returns, so the client
// authentication strategy reads the recorded error from the context instead. For
// both calls, the recorded error tells the strategy that the failure is a storage
// failure rather than a verdict on the assertion, so it is returned as
// server_error. Storage decorators must pass ctx through to the backend unchanged.
func RecordClientAssertionStoreFailure(ctx context.Context, err error) {
	if f, ok := ctx.Value(clientAssertionStoreFailureKey{}).(*clientAssertionStoreFailure); ok {
		f.err = err
	}
}

// NewClientAssertionStoreFailureContext returns a context on which
// RecordClientAssertionStoreFailure records, and a function that returns what
// was recorded (nil if nothing was). The client authentication strategy uses it
// around fosite; storage tests use it to check what a backend reports.
func NewClientAssertionStoreFailureContext(ctx context.Context) (context.Context, func() error) {
	failure := &clientAssertionStoreFailure{}
	return context.WithValue(ctx, clientAssertionStoreFailureKey{}, failure), func() error { return failure.err }
}

// newClientAssertionErrorStrategy makes every rejected private_key_jwt client
// assertion surface as invalid_client, as RFC 6749 section 5.2 requires for a
// failed client authentication.
//
// fosite already does this for most failures, but a few escape with another
// error: an expired, not-yet-valid or future-issued assertion comes back as a
// plain error (HTTP 500 server_error), and an unknown signing key or a reused
// jti comes back as invalid_request / jti_known (HTTP 400). A request that sets
// client_assertion_type but omits client_assertion stays invalid_request (HTTP
// 400), as RFC 6749 section 5.2 says for a missing parameter. Errors that are
// not a verdict on the assertion are not rewritten into invalid_client: a
// misconfiguration is returned unchanged, and a storage failure while checking
// or recording the jti is reported by the storage backend through
// RecordClientAssertionStoreFailure and returned as server_error (HTTP 500).
type clientAssertionErrorStrategy struct {
	next oauth2.ClientAuthenticationStrategy
}

func newClientAssertionErrorStrategy(next oauth2.ClientAuthenticationStrategy) oauth2.ClientAuthenticationStrategy {
	return &clientAssertionErrorStrategy{next: next}
}

func (s *clientAssertionErrorStrategy) AuthMethodsSupported(ctx context.Context) []string {
	return s.next.AuthMethodsSupported(ctx)
}

func (s *clientAssertionErrorStrategy) AuthenticateClient(
	ctx context.Context, r *http.Request, form url.Values, strategy oauth2.EndpointClientAuthStrategy,
) (oauth2.Client, string, error) {
	if form.Get("client_assertion_type") == privateKeyJWTAssertionType && form.Get("client_assertion") == "" {
		return nil, "", oauth2.ErrInvalidRequest.WithHint(
			"The request parameter 'client_assertion' must be set when using 'client_assertion_type' of " +
				"'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'.")
	}
	if !isPrivateKeyJWTRequest(form) {
		return s.next.AuthenticateClient(ctx, r, form, strategy)
	}
	ctx, storeFailure := NewClientAssertionStoreFailureContext(ctx)
	client, method, err := s.next.AuthenticateClient(ctx, r, form, strategy)
	if err == nil {
		return client, method, nil
	}
	if failure := storeFailure(); failure != nil {
		return nil, "", oauth2.ErrServerError.WithWrap(failure).WithDebug(failure.Error())
	}
	return client, method, mapClientAssertionError(err)
}

// isClientAssertionTimeError reports whether err is a JWT time-claim validation
// failure (expired, used before issued, or not valid yet) and nothing else.
func isClientAssertionTimeError(err error) bool {
	var valErr *jwt.ValidationError
	if errors.As(err, &valErr) && valErr.Errors != 0 {
		const timeFlags = jwt.ValidationErrorExpired | jwt.ValidationErrorIssuedAt | jwt.ValidationErrorNotValidYet
		return valErr.Errors&^timeFlags == 0
	}
	var rfcErr *oauth2.RFC6749Error
	if errors.As(err, &rfcErr) {
		return false
	}
	_, ok := clientAssertionClaimErrors[err.Error()]
	return ok
}

func mapClientAssertionError(err error) error {
	if isClientAssertionTimeError(err) {
		return oauth2.ErrInvalidClient.
			WithHint("The 'client_assertion' claims could not be validated, check the iat, nbf and exp values.").
			WithWrap(err)
	}
	var rfcErr *oauth2.RFC6749Error
	if errors.As(err, &rfcErr) {
		switch rfcErr.ErrorField {
		case oauth2.ErrInvalidRequest.ErrorField, oauth2.ErrJTIKnown.ErrorField:
			return oauth2.ErrInvalidClient.WithHint(rfcErr.HintField).WithWrap(err)
		}
		return err
	}
	return err
}
