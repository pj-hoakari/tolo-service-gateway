package authn

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	connectrpc "connectrpc.com/connect/v2"

	"github.com/pj-hoakari/tolo-service-gateway/internal/dpop"
	"github.com/pj-hoakari/tolo-service-gateway/internal/registry"
)

const (
	workloadAuthorizationHeader   = "Workload-Authorization"
	serverlessAuthorizationHeader = "X-Serverless-Authorization"
	authorizationHeader           = "Authorization"
	dpopHeader                    = "DPoP"
	callerServiceHeader           = "Tolo-Caller-Service"
)

const bearerScheme = "bearer"

const (
	ReasonWorkloadAuthorization    = "workload_authorization"
	ReasonCallerServiceOnPublic    = "caller_service_on_public"
	ReasonExternalAuthorization    = "external_authorization"
	ReasonAnonymousRejected        = "anonymous_rejected"
	ReasonDPoPUnsupported          = "dpop_unsupported"
	ReasonDPoPProofMissing         = "dpop_proof_missing"
	ReasonDPoPProofInvalid         = "dpop_proof_invalid"
	ReasonDPoPProofMismatch        = "dpop_proof_mismatch"
	ReasonDPoPProofReplay          = "dpop_proof_replay"
	ReasonMalformedAuthorization   = "malformed_authorization"
	ReasonVerifierUnavailable      = "verifier_unavailable"
	ReasonInvalidToken             = "invalid_token"
	ReasonInternalOnly             = "internal_only"
	ReasonTokenUseMismatch         = "token_use_mismatch" //nolint:gosec // an audit vocabulary word, not a credential
	ReasonMissingScope             = "missing_scope"
	ReasonIntrospectionUnavailable = "introspection_unavailable"
	ReasonTokenRevoked             = "token_revoked"
)

var ErrVerifierUnavailable = errors.New("authn: the external token verifier is unavailable")

type ExternalToken struct {
	Subject           string
	ClientID          string
	TokenUse          string
	Scope             string
	JTI               string
	TenantID          string
	EventID           string
	ExpiresAt         time.Time
	SenderConstrained bool
	Confirmation      string
}

type HTTPRequest struct {
	Method string
	URL    string
}

type requestContextKey struct{}

func ContextWithRequest(ctx context.Context, method, publicURL string) context.Context {
	return context.WithValue(ctx, requestContextKey{}, HTTPRequest{Method: method, URL: publicURL})
}

func requestFromContext(ctx context.Context) (HTTPRequest, bool) {
	request, ok := ctx.Value(requestContextKey{}).(HTTPRequest)

	return request, ok
}

type ExternalVerifier interface {
	Verify(ctx context.Context, token string) (ExternalToken, error)
}

type Introspector interface {
	Active(ctx context.Context, token string, verified ExternalToken) (bool, error)
}

type Rejection struct {
	Code   connectrpc.Code
	Reason string
}

type Result struct {
	External *ExternalToken
}

type DPoPProofVerifier interface {
	Verify(ctx context.Context, proof string, request dpop.Request) error
}

type Authenticator struct {
	verifier     ExternalVerifier
	introspector Introspector
	dpop         DPoPProofVerifier
}

func NewAuthenticator(verifier ExternalVerifier, introspector Introspector, dpopVerifier DPoPProofVerifier) *Authenticator {
	return &Authenticator{verifier: verifier, introspector: introspector, dpop: dpopVerifier}
}

func (a *Authenticator) Authenticate(ctx context.Context, header http.Header, entry registry.Entry) (Result, *Rejection) {
	if present(header, callerServiceHeader) {
		return anonymousResult(), unauthenticated(ReasonCallerServiceOnPublic)
	}

	if present(header, workloadAuthorizationHeader) || present(header, serverlessAuthorizationHeader) {
		return anonymousResult(), unauthenticated(ReasonWorkloadAuthorization)
	}

	values, carried := header[http.CanonicalHeaderKey(authorizationHeader)]
	if !carried {
		return withoutCredentials(entry)
	}

	return a.external(ctx, header, values, entry)
}

func (a *Authenticator) external(ctx context.Context, header http.Header, values []string, entry registry.Entry) (Result, *Rejection) {
	token, wellFormed := bearerToken(values)
	if !wellFormed {
		return anonymousResult(), unauthenticated(ReasonMalformedAuthorization)
	}

	if a.verifier == nil {
		return anonymousResult(), unauthenticated(ReasonExternalAuthorization)
	}

	verified, err := a.verifier.Verify(ctx, token)
	if err != nil {
		return anonymousResult(), verificationRejection(ctx, err)
	}

	if verified.Confirmation != "" {
		if rejection := a.verifyDPoP(ctx, header, token, verified.Confirmation); rejection != nil {
			return anonymousResult(), rejection
		}
	}

	return Result{External: &verified}, a.authorize(ctx, token, verified, entry)
}

func (a *Authenticator) verifyDPoP(ctx context.Context, header http.Header, token, thumbprint string) *Rejection {
	values := header[http.CanonicalHeaderKey(dpopHeader)]

	switch {
	case len(values) == 0 || (len(values) == 1 && strings.TrimSpace(values[0]) == ""):
		return unauthenticated(ReasonDPoPProofMissing)
	case len(values) != 1:
		return unauthenticated(ReasonDPoPProofInvalid)
	}

	request, ok := requestFromContext(ctx)
	if !ok || request.Method == "" || request.URL == "" {
		return unauthenticated(ReasonDPoPProofInvalid)
	}

	if a.dpop == nil {
		slog.WarnContext(ctx, "the dpop proof verifier is not configured")

		return unauthenticated(ReasonDPoPProofInvalid)
	}

	err := a.dpop.Verify(ctx, values[0], dpop.Request{
		Method:      request.Method,
		URL:         request.URL,
		AccessToken: token,
		Thumbprint:  thumbprint,
	})
	if err == nil {
		return nil
	}

	reason := ReasonDPoPProofInvalid

	switch {
	case errors.Is(err, dpop.ErrReplay):
		reason = ReasonDPoPProofReplay
	case errors.Is(err, dpop.ErrMismatch):
		reason = ReasonDPoPProofMismatch
	}

	slog.WarnContext(ctx, "dpop proof verification failed", "reason", reason, "error", err)

	return unauthenticated(reason)
}

func verificationRejection(ctx context.Context, err error) *Rejection {
	slog.WarnContext(ctx, "external token verification failed", "error", err)

	if errors.Is(err, ErrVerifierUnavailable) {
		return &Rejection{Code: connectrpc.CodeUnavailable, Reason: ReasonVerifierUnavailable}
	}

	return unauthenticated(ReasonInvalidToken)
}

func (a *Authenticator) authorize(ctx context.Context, raw string, token ExternalToken, entry registry.Entry) *Rejection {
	if len(entry.ExternalTokenUses) == 0 {
		if entry.Service {
			return &Rejection{Code: connectrpc.CodePermissionDenied, Reason: ReasonInternalOnly}
		}

		return unauthenticated(ReasonTokenUseMismatch)
	}

	if !slices.Contains(entry.ExternalTokenUses, token.TokenUse) {
		return unauthenticated(ReasonTokenUseMismatch)
	}

	granted := strings.Fields(token.Scope)

	for _, required := range entry.RequiredScopes {
		if !slices.Contains(granted, required) {
			return &Rejection{Code: connectrpc.CodePermissionDenied, Reason: ReasonMissingScope}
		}
	}

	if entry.Introspection {
		return a.introspect(ctx, raw, token)
	}

	return nil
}

func (a *Authenticator) introspect(ctx context.Context, raw string, token ExternalToken) *Rejection {
	if a.introspector == nil {
		return unauthenticated(ReasonIntrospectionUnavailable)
	}

	active, err := a.introspector.Active(ctx, raw, token)
	if err != nil {
		slog.WarnContext(ctx, "asking the IdP whether the external token is active failed", "error", err)

		return unauthenticated(ReasonIntrospectionUnavailable)
	}

	if !active {
		return unauthenticated(ReasonTokenRevoked)
	}

	return nil
}

func withoutCredentials(entry registry.Entry) (Result, *Rejection) {
	if !entry.Anonymous {
		return anonymousResult(), unauthenticated(ReasonAnonymousRejected)
	}

	return anonymousResult(), nil
}

func bearerToken(values []string) (string, bool) {
	if len(values) != 1 {
		return "", false
	}

	fields := strings.Fields(values[0])
	if len(fields) != 2 || !strings.EqualFold(fields[0], bearerScheme) {
		return "", false
	}

	return fields[1], true
}

func anonymousResult() Result {
	return Result{External: nil}
}

func unauthenticated(reason string) *Rejection {
	return &Rejection{Code: connectrpc.CodeUnauthenticated, Reason: reason}
}

func present(header http.Header, name string) bool {
	_, ok := header[http.CanonicalHeaderKey(name)]

	return ok
}
