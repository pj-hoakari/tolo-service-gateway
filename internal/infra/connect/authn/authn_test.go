package authn_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connectrpc "connectrpc.com/connect/v2"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/pj-hoakari/tolo-service-gateway/internal/catalog"
	"github.com/pj-hoakari/tolo-service-gateway/internal/dpop"
	"github.com/pj-hoakari/tolo-service-gateway/internal/infra/connect/authn"
	"github.com/pj-hoakari/tolo-service-gateway/internal/registry"
)

const (
	anonymousProcedure     = "/greet.v1.GreetService/Ping"
	authenticatedProcedure = "/greet.v1.GreetService/Greet"
	serviceOnlyProcedure   = "/tolo.tenant.v1.TenantService/GetEvent"
)

const (
	acceptedToken    = "external-token-a"
	constrainedToken = "external-token-b"
	otherUseToken    = "external-token-c"
	scopelessToken   = "external-token-d"
	unknownToken     = "external-token-e"
)

const (
	tenantID = "a1b2c3d4e5f60718"
	subject  = "user-1"
	clientID = "admin-ui"
	sourceID = "external-jti-1"
)

var (
	errUnknownToken        = errors.New("unknown token")
	errIntrospectionFailed = errors.New("the IdP cannot be reached")
)

const (
	dpopMethod = "POST"
	dpopURL    = "https://gateway.example.test/greet.v1.GreetService/Greet"
)

var (
	dpopTestKey = sync.OnceValue(func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}

		return key
	})
	dpopOtherKey = sync.OnceValue(func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}

		return key
	})
)

func dpopBase64(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func dpopJWK(key *ecdsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   dpopBase64(key.X.FillBytes(make([]byte, 32))),
		"y":   dpopBase64(key.Y.FillBytes(make([]byte, 32))),
	}
}

func dpopThumbprint(key *ecdsa.PublicKey) string {
	canonical := fmt.Sprintf(
		`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
		dpopBase64(key.X.FillBytes(make([]byte, 32))),
		dpopBase64(key.Y.FillBytes(make([]byte, 32))),
	)
	digest := sha256.Sum256([]byte(canonical))

	return dpopBase64(digest[:])
}

func dpopATH(token string) string {
	digest := sha256.Sum256([]byte(token))

	return dpopBase64(digest[:])
}

func dpopClaims(token string) map[string]any {
	return map[string]any{
		"jti": "proof-jti-1",
		"htm": dpopMethod,
		"htu": dpopURL,
		"iat": time.Now().Unix(),
		"ath": dpopATH(token),
	}
}

func signDPoPProof(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()

	header, err := json.Marshal(map[string]any{
		"typ": "dpop+jwt",
		"alg": "ES256",
		"jwk": dpopJWK(&key.PublicKey),
	})
	if err != nil {
		t.Fatalf("Marshal(header) error = %v, want nil", err)
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("Marshal(claims) error = %v, want nil", err)
	}

	signingInput := dpopBase64(header) + "." + dpopBase64(payload)
	digest := sha256.Sum256([]byte(signingInput))

	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign() error = %v, want nil", err)
	}

	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)

	return signingInput + "." + dpopBase64(signature)
}

type fakeVerifier struct {
	tokens map[string]authn.ExternalToken
	err    error
}

func (v fakeVerifier) Verify(_ context.Context, token string) (authn.ExternalToken, error) {
	var zero authn.ExternalToken

	if v.err != nil {
		return zero, v.err
	}

	verified, known := v.tokens[token]
	if !known {
		return zero, fmt.Errorf("%w: %d bytes", errUnknownToken, len(token))
	}

	return verified, nil
}

func externalToken(tokenUse, scope string) authn.ExternalToken {
	return authn.ExternalToken{
		Subject:           subject,
		ClientID:          clientID,
		TokenUse:          tokenUse,
		Scope:             scope,
		JTI:               sourceID,
		TenantID:          tenantID,
		EventID:           "",
		ExpiresAt:         time.Now().Add(15 * time.Minute),
		SenderConstrained: false,
	}
}

func newAuthenticator() *authn.Authenticator {
	return newAuthenticatorWithVerifier(fakeVerifier{
		tokens: map[string]authn.ExternalToken{
			acceptedToken:    externalToken("tenant_access", "greeting.read"),
			constrainedToken: constrainedExternalToken(),
			otherUseToken:    externalToken("registration", "greeting.read"),
			scopelessToken:   externalToken("tenant_access", ""),
		},
		err: nil,
	})
}

func constrainedExternalToken() authn.ExternalToken {
	constrained := externalToken("tenant_access", "greeting.read")
	constrained.SenderConstrained = true
	constrained.Confirmation = dpopThumbprint(&dpopTestKey().PublicKey)

	return constrained
}

func newAuthenticatorWithVerifier(verifier authn.ExternalVerifier) *authn.Authenticator {
	return authn.NewAuthenticator(verifier, nil, dpop.NewVerifier(dpop.Config{}))
}

func lookup(t *testing.T, procedure string) registry.Entry {
	t.Helper()

	built, err := registry.Build(catalog.Bindings(), catalog.Overrides(), protoregistry.GlobalFiles)
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	entry, registered := built.Lookup(procedure)
	if !registered {
		t.Fatalf("Lookup(%q) is not registered", procedure)
	}

	return entry
}

func headerWith(values map[string][]string) http.Header {
	header := make(http.Header)

	for name, value := range values {
		header[http.CanonicalHeaderKey(name)] = value
	}

	return header
}

func bearer(token string) map[string][]string {
	return map[string][]string{"Authorization": {"Bearer " + token}}
}

func TestAuthenticateAcceptsAnAnonymousProcedureWithoutCredentials(t *testing.T) {
	t.Parallel()

	result, rejection := newAuthenticator().Authenticate(t.Context(), headerWith(nil), lookup(t, anonymousProcedure))

	if rejection != nil {
		t.Fatalf("Authenticate() rejected the request with %q, want it accepted", rejection.Reason)
	}

	if result.External != nil {
		t.Errorf("result.External = %#v, want nil", result.External)
	}
}

func TestAuthenticateAcceptsAVerifiedExternalToken(t *testing.T) {
	t.Parallel()

	tests := map[string]map[string][]string{
		"the bearer scheme":              bearer(acceptedToken),
		"the bearer scheme in lowercase": {"Authorization": {"bearer " + acceptedToken}},
		"the bearer scheme in uppercase": {"Authorization": {"BEARER " + acceptedToken}},
	}

	for name, header := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result, rejection := newAuthenticator().Authenticate(
				t.Context(),
				headerWith(header),
				lookup(t, authenticatedProcedure),
			)

			if rejection != nil {
				t.Fatalf("Authenticate() rejected the request with %q, want it accepted", rejection.Reason)
			}

			if result.External == nil {
				t.Fatal("result.External = nil, want the verified token")
			}

			if got, want := result.External.Subject, subject; got != want {
				t.Errorf("subject = %q, want %q", got, want)
			}

			if got, want := result.External.JTI, sourceID; got != want {
				t.Errorf("jti = %q, want %q", got, want)
			}
		})
	}
}

func TestAuthenticateNamesTheReason(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		procedure  string
		header     map[string][]string
		wantCode   connectrpc.Code
		wantReason string
	}{
		"a workload credential": {
			procedure:  anonymousProcedure,
			header:     map[string][]string{"Workload-Authorization": {""}},
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonWorkloadAuthorization,
		},
		"a serverless credential": {
			procedure:  anonymousProcedure,
			header:     map[string][]string{"X-Serverless-Authorization": {"Bearer inside"}},
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonWorkloadAuthorization,
		},
		"a workload credential is named before an external token": {
			procedure: authenticatedProcedure,
			header: map[string][]string{
				"Workload-Authorization": {"Bearer inside"},
				"Authorization":          {"Bearer " + acceptedToken},
			},
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonWorkloadAuthorization,
		},
		"a declared caller service": {
			procedure:  anonymousProcedure,
			header:     map[string][]string{"Tolo-Caller-Service": {"tolo-observation"}},
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonCallerServiceOnPublic,
		},
		"a declared caller service beside a usable token": {
			procedure: authenticatedProcedure,
			header: map[string][]string{
				"Tolo-Caller-Service": {"tolo-observation"},
				"Authorization":       {"Bearer " + acceptedToken},
			},
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonCallerServiceOnPublic,
		},
		"two authorization values": {
			procedure: authenticatedProcedure,
			header: map[string][]string{
				"Authorization": {"Bearer " + acceptedToken, "Bearer " + otherUseToken},
			},
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonMalformedAuthorization,
		},
		"a scheme without a token": {
			procedure:  authenticatedProcedure,
			header:     map[string][]string{"Authorization": {"Bearer"}},
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonMalformedAuthorization,
		},
		"an empty authorization value": {
			procedure:  authenticatedProcedure,
			header:     map[string][]string{"Authorization": {""}},
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonMalformedAuthorization,
		},
		"another scheme": {
			procedure:  authenticatedProcedure,
			header:     map[string][]string{"Authorization": {"Basic " + acceptedToken}},
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonMalformedAuthorization,
		},
		"a token without a scheme": {
			procedure:  authenticatedProcedure,
			header:     map[string][]string{"Authorization": {acceptedToken}},
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonMalformedAuthorization,
		},
		"a token the verifier does not know": {
			procedure:  authenticatedProcedure,
			header:     bearer(unknownToken),
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonInvalidToken,
		},
		"a sender-constrained token without a proof": {
			procedure:  authenticatedProcedure,
			header:     bearer(constrainedToken),
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonDPoPProofMissing,
		},
		"a sender-constrained token with an empty proof": {
			procedure: authenticatedProcedure,
			header: map[string][]string{
				"Authorization": {"Bearer " + constrainedToken},
				"DPoP":          {""},
			},
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonDPoPProofMissing,
		},
		"a sender-constrained token with two proofs": {
			procedure: authenticatedProcedure,
			header: map[string][]string{
				"Authorization": {"Bearer " + constrainedToken},
				"DPoP":          {"one", "two"},
			},
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonDPoPProofInvalid,
		},
		"a malformed proof": {
			procedure: authenticatedProcedure,
			header: map[string][]string{
				"Authorization": {"Bearer " + constrainedToken},
				"DPoP":          {"not-a-proof"},
			},
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonDPoPProofInvalid,
		},
		"an external token on a service-only procedure": {
			procedure:  serviceOnlyProcedure,
			header:     bearer(acceptedToken),
			wantCode:   connectrpc.CodePermissionDenied,
			wantReason: authn.ReasonInternalOnly,
		},
		"an external token on an anonymous procedure": {
			procedure:  anonymousProcedure,
			header:     bearer(acceptedToken),
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonTokenUseMismatch,
		},
		"a token use the procedure does not accept": {
			procedure:  authenticatedProcedure,
			header:     bearer(otherUseToken),
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonTokenUseMismatch,
		},
		"a token without the required scope": {
			procedure:  authenticatedProcedure,
			header:     bearer(scopelessToken),
			wantCode:   connectrpc.CodePermissionDenied,
			wantReason: authn.ReasonMissingScope,
		},
		"an authenticated procedure without credentials": {
			procedure:  authenticatedProcedure,
			header:     nil,
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonAnonymousRejected,
		},
		"a service-only procedure without credentials": {
			procedure:  serviceOnlyProcedure,
			header:     nil,
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonAnonymousRejected,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, rejection := newAuthenticator().Authenticate(t.Context(), headerWith(test.header), lookup(t, test.procedure))

			if rejection == nil {
				t.Fatal("Authenticate() accepted the request, want it rejected")
			}

			if rejection.Code != test.wantCode {
				t.Errorf("code = %v, want %v", rejection.Code, test.wantCode)
			}

			if rejection.Reason != test.wantReason {
				t.Errorf("reason = %q, want %q", rejection.Reason, test.wantReason)
			}
		})
	}
}

type fakeIntrospector struct {
	active bool
	err    error
	calls  *atomic.Int64
	tokens chan string
}

func newFakeIntrospector(active bool, err error) fakeIntrospector {
	return fakeIntrospector{active: active, err: err, calls: &atomic.Int64{}, tokens: make(chan string, 4)}
}

func (i fakeIntrospector) Active(_ context.Context, token string, _ authn.ExternalToken) (bool, error) {
	i.calls.Add(1)

	select {
	case i.tokens <- token:
	default:
	}

	if i.err != nil {
		return false, i.err
	}

	return i.active, nil
}

func introspectionEntry(scope string) registry.Entry {
	return registry.Entry{
		Procedure:         "/tolo.tenant.v1.TenantService/ArchiveTenant",
		Destination:       "tolo-tenant-management",
		Anonymous:         false,
		ExternalTokenUses: []string{"tenant_access"},
		Service:           false,
		RequiredScopes:    []string{scope},
		Introspection:     true,
	}
}

func TestAuthenticateAsksTheIDPWhetherTheTokenIsActive(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		active     bool
		err        error
		wantCode   connectrpc.Code
		wantReason string
	}{
		"an active token": {
			active:     true,
			err:        nil,
			wantCode:   0,
			wantReason: "",
		},
		"a revoked token": {
			active:     false,
			err:        nil,
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonTokenRevoked,
		},
		"an IdP that cannot be asked": {
			active:     false,
			err:        errIntrospectionFailed,
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonIntrospectionUnavailable,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			introspector := newFakeIntrospector(test.active, test.err)

			authenticator := authn.NewAuthenticator(fakeVerifier{
				tokens: map[string]authn.ExternalToken{
					acceptedToken: externalToken("tenant_access", "tenant.manage"),
				},
				err: nil,
			}, introspector, nil)

			_, rejection := authenticator.Authenticate(
				t.Context(),
				headerWith(bearer(acceptedToken)),
				introspectionEntry("tenant.manage"),
			)

			switch {
			case test.wantReason == "" && rejection != nil:
				t.Fatalf("Authenticate() rejected the request with %q, want it accepted", rejection.Reason)
			case test.wantReason != "" && rejection == nil:
				t.Fatal("Authenticate() accepted the request, want it rejected")
			case rejection != nil:
				if rejection.Code != test.wantCode {
					t.Errorf("code = %v, want %v", rejection.Code, test.wantCode)
				}

				if rejection.Reason != test.wantReason {
					t.Errorf("reason = %q, want %q", rejection.Reason, test.wantReason)
				}
			}

			if got := introspector.calls.Load(); got != 1 {
				t.Errorf("introspection calls = %d, want 1", got)
			}

			if got := <-introspector.tokens; got != acceptedToken {
				t.Errorf("introspected token = %q, want the token the request carried", got)
			}
		})
	}
}

func TestAuthenticateRejectsProceduresThatNeedIntrospectionWithoutAnIntrospector(t *testing.T) {
	t.Parallel()

	authenticator := authn.NewAuthenticator(fakeVerifier{
		tokens: map[string]authn.ExternalToken{
			acceptedToken: externalToken("tenant_access", "tenant.manage"),
		},
		err: nil,
	}, nil, nil)

	_, rejection := authenticator.Authenticate(
		t.Context(),
		headerWith(bearer(acceptedToken)),
		introspectionEntry("tenant.manage"),
	)

	if rejection == nil {
		t.Fatal("Authenticate() accepted the request, want it rejected")
	}

	if rejection.Code != connectrpc.CodeUnauthenticated {
		t.Errorf("code = %v, want %v", rejection.Code, connectrpc.CodeUnauthenticated)
	}

	if rejection.Reason != authn.ReasonIntrospectionUnavailable {
		t.Errorf("reason = %q, want %q", rejection.Reason, authn.ReasonIntrospectionUnavailable)
	}
}

func TestAuthenticateLeavesTheIDPAloneWhenItCannotChangeTheOutcome(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		entry      registry.Entry
		wantReason string
	}{
		"a procedure that does not need introspection": {
			entry:      lookup(t, authenticatedProcedure),
			wantReason: "",
		},
		"a token without the required scope": {
			entry:      introspectionEntry("tenant.manage"),
			wantReason: authn.ReasonMissingScope,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			introspector := newFakeIntrospector(true, nil)

			authenticator := authn.NewAuthenticator(fakeVerifier{
				tokens: map[string]authn.ExternalToken{
					acceptedToken: externalToken("tenant_access", "greeting.read"),
				},
				err: nil,
			}, introspector, nil)

			_, rejection := authenticator.Authenticate(t.Context(), headerWith(bearer(acceptedToken)), test.entry)

			switch {
			case test.wantReason == "" && rejection != nil:
				t.Fatalf("Authenticate() rejected the request with %q, want it accepted", rejection.Reason)
			case test.wantReason != "" && rejection == nil:
				t.Fatal("Authenticate() accepted the request, want it rejected")
			case rejection != nil && rejection.Reason != test.wantReason:
				t.Errorf("reason = %q, want %q", rejection.Reason, test.wantReason)
			}

			if got := introspector.calls.Load(); got != 0 {
				t.Errorf("introspection calls = %d, want none", got)
			}
		})
	}
}

func TestAuthenticateKeepsTheVerifiedTokenOnAnAuthorizationFailure(t *testing.T) {
	t.Parallel()

	result, rejection := newAuthenticator().Authenticate(
		t.Context(),
		headerWith(bearer(scopelessToken)),
		lookup(t, authenticatedProcedure),
	)

	if rejection == nil {
		t.Fatal("Authenticate() accepted the request, want it rejected")
	}

	if result.External == nil {
		t.Fatal("result.External = nil, want the verified token")
	}

	if got, want := result.External.ClientID, clientID; got != want {
		t.Errorf("client ID = %q, want %q", got, want)
	}
}

func TestAuthenticateLeavesTheTokenOutOfTheResultBeforeItIsVerified(t *testing.T) {
	t.Parallel()

	tests := map[string]map[string][]string{
		"a malformed authorization":          {"Authorization": {"Bearer"}},
		"a token the verifier does not know": bearer(unknownToken),
		"a sender-constrained token":         bearer(constrainedToken),
	}

	for name, header := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result, rejection := newAuthenticator().Authenticate(
				t.Context(),
				headerWith(header),
				lookup(t, authenticatedProcedure),
			)

			if rejection == nil {
				t.Fatal("Authenticate() accepted the request, want it rejected")
			}

			if result.External != nil {
				t.Errorf("result.External = %#v, want nil", result.External)
			}
		})
	}
}

func TestAuthenticateRejectsExternalTokensWithoutAVerifier(t *testing.T) {
	t.Parallel()

	for name, procedure := range map[string]string{
		"an anonymous procedure":     anonymousProcedure,
		"an authenticated procedure": authenticatedProcedure,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, rejection := authn.NewAuthenticator(nil, nil, nil).Authenticate(
				t.Context(),
				headerWith(bearer(acceptedToken)),
				lookup(t, procedure),
			)

			if rejection == nil {
				t.Fatal("Authenticate() accepted the request, want it rejected")
			}

			if rejection.Code != connectrpc.CodeUnauthenticated {
				t.Errorf("code = %v, want %v", rejection.Code, connectrpc.CodeUnauthenticated)
			}

			if rejection.Reason != authn.ReasonExternalAuthorization {
				t.Errorf("reason = %q, want %q", rejection.Reason, authn.ReasonExternalAuthorization)
			}
		})
	}
}

func TestAuthenticateReportsAnUnavailableVerifier(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err        error
		wantCode   connectrpc.Code
		wantReason string
	}{
		"the verifier cannot be reached": {
			err:        fmt.Errorf("fetch the JWKS: %w", authn.ErrVerifierUnavailable),
			wantCode:   connectrpc.CodeUnavailable,
			wantReason: authn.ReasonVerifierUnavailable,
		},
		"the token does not verify": {
			err:        errors.New("the signature does not match"),
			wantCode:   connectrpc.CodeUnauthenticated,
			wantReason: authn.ReasonInvalidToken,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			authenticator := authn.NewAuthenticator(fakeVerifier{tokens: nil, err: test.err}, nil, nil)

			_, rejection := authenticator.Authenticate(
				t.Context(),
				headerWith(bearer(acceptedToken)),
				lookup(t, authenticatedProcedure),
			)

			if rejection == nil {
				t.Fatal("Authenticate() accepted the request, want it rejected")
			}

			if rejection.Code != test.wantCode {
				t.Errorf("code = %v, want %v", rejection.Code, test.wantCode)
			}

			if rejection.Reason != test.wantReason {
				t.Errorf("reason = %q, want %q", rejection.Reason, test.wantReason)
			}
		})
	}
}

func TestAuthenticateMatchesScopesWhole(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		required []string
		scope    string
		accepted bool
	}{
		"every required scope is granted": {
			required: []string{"events.read", "events.manage"},
			scope:    "events.read events.manage tenant.read",
			accepted: true,
		},
		"one of the required scopes is missing": {
			required: []string{"events.read", "events.manage"},
			scope:    "events.read tenant.read",
			accepted: false,
		},
		"a longer scope does not stand in for the required one": {
			required: []string{"events.read"},
			scope:    "events.readx",
			accepted: false,
		},
		"a procedure without required scopes takes any token": {
			required: nil,
			scope:    "",
			accepted: true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			entry := registry.Entry{
				Procedure:         "/tolo.tenant.v1.TenantService/ListEvents",
				Destination:       "tolo-tenant-management",
				Anonymous:         false,
				ExternalTokenUses: []string{"tenant_access"},
				Service:           false,
				RequiredScopes:    test.required,
				Introspection:     false,
			}

			authenticator := authn.NewAuthenticator(fakeVerifier{
				tokens: map[string]authn.ExternalToken{
					acceptedToken: externalToken("tenant_access", test.scope),
				},
				err: nil,
			}, nil, nil)

			_, rejection := authenticator.Authenticate(t.Context(), headerWith(bearer(acceptedToken)), entry)

			if test.accepted {
				if rejection != nil {
					t.Fatalf("Authenticate() rejected the request with %q, want it accepted", rejection.Reason)
				}

				return
			}

			if rejection == nil {
				t.Fatal("Authenticate() accepted the request, want it rejected")
			}

			if rejection.Code != connectrpc.CodePermissionDenied {
				t.Errorf("code = %v, want %v", rejection.Code, connectrpc.CodePermissionDenied)
			}

			if rejection.Reason != authn.ReasonMissingScope {
				t.Errorf("reason = %q, want %q", rejection.Reason, authn.ReasonMissingScope)
			}
		})
	}
}

func constrainedHeader(proof string) http.Header {
	return headerWith(map[string][]string{
		"Authorization": {"Bearer " + constrainedToken},
		"DPoP":          {proof},
	})
}

func TestAuthenticateAcceptsAConstrainedTokenWithAValidProof(t *testing.T) {
	t.Parallel()

	proof := signDPoPProof(t, dpopTestKey(), dpopClaims(constrainedToken))

	result, rejection := newAuthenticator().Authenticate(
		authn.ContextWithRequest(t.Context(), dpopMethod, dpopURL),
		constrainedHeader(proof),
		lookup(t, authenticatedProcedure),
	)

	if rejection != nil {
		t.Fatalf("Authenticate() rejected the request with %q, want it accepted", rejection.Reason)
	}

	if result.External == nil {
		t.Fatal("result.External = nil, want the verified token")
	}

	if got, want := result.External.Confirmation, dpopThumbprint(&dpopTestKey().PublicKey); got != want {
		t.Errorf("confirmation = %q, want %q", got, want)
	}
}

func TestAuthenticateRejectsAConstrainedTokenWithAnInvalidProof(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		proof      func() string
		wantReason string
	}{
		"another key": {
			proof: func() string {
				return signDPoPProof(t, dpopOtherKey(), dpopClaims(constrainedToken))
			},
			wantReason: authn.ReasonDPoPProofMismatch,
		},
		"another access token hash": {
			proof: func() string {
				claims := dpopClaims(constrainedToken)
				claims["ath"] = dpopATH("another-token")

				return signDPoPProof(t, dpopTestKey(), claims)
			},
			wantReason: authn.ReasonDPoPProofMismatch,
		},
		"another method": {
			proof: func() string {
				claims := dpopClaims(constrainedToken)
				claims["htm"] = "GET"

				return signDPoPProof(t, dpopTestKey(), claims)
			},
			wantReason: authn.ReasonDPoPProofMismatch,
		},
		"another URL": {
			proof: func() string {
				claims := dpopClaims(constrainedToken)
				claims["htu"] = "https://gateway.example.test/other"

				return signDPoPProof(t, dpopTestKey(), claims)
			},
			wantReason: authn.ReasonDPoPProofMismatch,
		},
		"an expired proof": {
			proof: func() string {
				claims := dpopClaims(constrainedToken)
				claims["iat"] = time.Now().Add(-2 * time.Minute).Unix()

				return signDPoPProof(t, dpopTestKey(), claims)
			},
			wantReason: authn.ReasonDPoPProofInvalid,
		},
		"a proof from the future": {
			proof: func() string {
				claims := dpopClaims(constrainedToken)
				claims["iat"] = time.Now().Add(2 * time.Minute).Unix()

				return signDPoPProof(t, dpopTestKey(), claims)
			},
			wantReason: authn.ReasonDPoPProofInvalid,
		},
		"a proof without jti": {
			proof: func() string {
				claims := dpopClaims(constrainedToken)
				delete(claims, "jti")

				return signDPoPProof(t, dpopTestKey(), claims)
			},
			wantReason: authn.ReasonDPoPProofInvalid,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, rejection := newAuthenticator().Authenticate(
				authn.ContextWithRequest(t.Context(), dpopMethod, dpopURL),
				constrainedHeader(test.proof()),
				lookup(t, authenticatedProcedure),
			)

			if rejection == nil {
				t.Fatal("Authenticate() accepted the request, want it rejected")
			}

			if rejection.Code != connectrpc.CodeUnauthenticated {
				t.Errorf("code = %v, want %v", rejection.Code, connectrpc.CodeUnauthenticated)
			}

			if rejection.Reason != test.wantReason {
				t.Errorf("reason = %q, want %q", rejection.Reason, test.wantReason)
			}
		})
	}
}

func TestAuthenticateRejectsAReplayedProof(t *testing.T) {
	t.Parallel()

	authenticator := newAuthenticator()
	header := constrainedHeader(signDPoPProof(t, dpopTestKey(), dpopClaims(constrainedToken)))
	ctx := authn.ContextWithRequest(t.Context(), dpopMethod, dpopURL)
	entry := lookup(t, authenticatedProcedure)

	if _, rejection := authenticator.Authenticate(ctx, header, entry); rejection != nil {
		t.Fatalf("the first Authenticate() was rejected with %q, want it accepted", rejection.Reason)
	}

	_, rejection := authenticator.Authenticate(ctx, header, entry)
	if rejection == nil {
		t.Fatal("the second Authenticate() accepted the replay, want it rejected")
	}

	if rejection.Reason != authn.ReasonDPoPProofReplay {
		t.Errorf("reason = %q, want %q", rejection.Reason, authn.ReasonDPoPProofReplay)
	}
}

func TestAuthenticateAcceptsAnUnboundTokenWithADPoPHeader(t *testing.T) {
	t.Parallel()

	result, rejection := newAuthenticator().Authenticate(
		t.Context(),
		headerWith(map[string][]string{
			"Authorization": {"Bearer " + acceptedToken},
			"DPoP":          {"not-verified-for-an-unbound-token"},
		}),
		lookup(t, authenticatedProcedure),
	)

	if rejection != nil {
		t.Fatalf("Authenticate() rejected the request with %q, want it accepted", rejection.Reason)
	}

	if result.External == nil {
		t.Fatal("result.External = nil, want the verified token")
	}
}

func TestAuthenticateTreatsADPoPProofWithoutATokenAsNoCredentials(t *testing.T) {
	t.Parallel()

	header := headerWith(map[string][]string{"DPoP": {"proof"}})

	if _, rejection := newAuthenticator().Authenticate(t.Context(), header, lookup(t, anonymousProcedure)); rejection != nil {
		t.Errorf("an anonymous procedure was rejected with %q, want it accepted", rejection.Reason)
	}

	_, rejection := newAuthenticator().Authenticate(t.Context(), header, lookup(t, authenticatedProcedure))
	if rejection == nil {
		t.Fatal("an authenticated procedure accepted the request, want it rejected")
	}

	if rejection.Reason != authn.ReasonAnonymousRejected {
		t.Errorf("reason = %q, want %q", rejection.Reason, authn.ReasonAnonymousRejected)
	}
}
