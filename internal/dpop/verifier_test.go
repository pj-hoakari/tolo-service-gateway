package dpop

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"
)

const (
	testMethod = "POST"
	testURL    = "https://gateway.example.test/greet.v1.GreetService/Greet"
	testToken  = "access-token-1"
	testJTI    = "proof-jti-1"
)

var (
	testECKey = sync.OnceValue(func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}

		return key
	})
	otherECKey = sync.OnceValue(func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}

		return key
	})
	testRSAKey = sync.OnceValue(func() *rsa.PrivateKey {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}

		return key
	})
)

var testNow = time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC)

type testClock struct {
	now time.Time
}

func (c *testClock) Now() time.Time {
	return c.now
}

func newTestVerifier(clock *testClock) *Verifier {
	return NewVerifier(Config{
		Clock:          clock.Now,
		ClockSkew:      0,
		ReplayTTL:      0,
		ReplayCapacity: 0,
	})
}

func b64(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func ecJWK(key *ecdsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   b64(key.X.FillBytes(make([]byte, 32))),
		"y":   b64(key.Y.FillBytes(make([]byte, 32))),
	}
}

func rsaJWK(key *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"n":   b64(key.N.Bytes()),
		"e":   b64(big.NewInt(int64(key.E)).Bytes()),
	}
}

func ecThumbprint(key *ecdsa.PublicKey) string {
	canonical := fmt.Sprintf(
		`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
		b64(key.X.FillBytes(make([]byte, 32))),
		b64(key.Y.FillBytes(make([]byte, 32))),
	)
	digest := sha256.Sum256([]byte(canonical))

	return b64(digest[:])
}

func rsaThumbprint(key *rsa.PublicKey) string {
	canonical := fmt.Sprintf(
		`{"e":"%s","kty":"RSA","n":"%s"}`,
		b64(big.NewInt(int64(key.E)).Bytes()),
		b64(key.N.Bytes()),
	)
	digest := sha256.Sum256([]byte(canonical))

	return b64(digest[:])
}

func athFor(token string) string {
	digest := sha256.Sum256([]byte(token))

	return b64(digest[:])
}

func testProofHeader(alg string, jwk map[string]any) map[string]any {
	return map[string]any{"typ": "dpop+jwt", "alg": alg, "jwk": jwk}
}

func testProofClaims(now time.Time) map[string]any {
	return map[string]any{
		"jti": testJTI,
		"htm": testMethod,
		"htu": testURL,
		"iat": now.Unix(),
		"ath": athFor(testToken),
	}
}

func signProof(t *testing.T, key any, header, claims map[string]any) string {
	t.Helper()

	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("Marshal(header) error = %v, want nil", err)
	}

	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("Marshal(claims) error = %v, want nil", err)
	}

	signingInput := b64(headerJSON) + "." + b64(payloadJSON)
	digest := sha256.Sum256([]byte(signingInput))

	var signature []byte

	switch private := key.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, private, digest[:])
		if err != nil {
			t.Fatalf("ecdsa.Sign() error = %v, want nil", err)
		}

		signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case *rsa.PrivateKey:
		signature, err = rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatalf("SignPKCS1v15() error = %v, want nil", err)
		}
	default:
		t.Fatalf("unsupported key type %T", key)
	}

	return signingInput + "." + b64(signature)
}

func ecProof(t *testing.T, claims map[string]any) string {
	t.Helper()

	return signProof(t, testECKey(), testProofHeader("ES256", ecJWK(&testECKey().PublicKey)), claims)
}

func defaultRequest() Request {
	return Request{
		Method:      testMethod,
		URL:         testURL,
		AccessToken: testToken,
		Thumbprint:  ecThumbprint(&testECKey().PublicKey),
	}
}

func TestVerifyAcceptsValidProofs(t *testing.T) {
	t.Parallel()

	clock := &testClock{now: testNow}

	tests := map[string]struct {
		proof   string
		request Request
	}{
		"an ES256 proof": {
			proof:   ecProof(t, testProofClaims(testNow)),
			request: defaultRequest(),
		},
		"an RS256 proof": {
			proof: signProof(
				t,
				testRSAKey(),
				testProofHeader("RS256", rsaJWK(&testRSAKey().PublicKey)),
				testProofClaims(testNow),
			),
			request: Request{
				Method:      testMethod,
				URL:         testURL,
				AccessToken: testToken,
				Thumbprint:  rsaThumbprint(&testRSAKey().PublicKey),
			},
		},
		"a lowercase htm": {
			proof: ecProof(t, func() map[string]any {
				claims := testProofClaims(testNow)
				claims["htm"] = "post"

				return claims
			}()),
			request: defaultRequest(),
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			verifier := newTestVerifier(clock)
			if err := verifier.Verify(t.Context(), test.proof, test.request); err != nil {
				t.Errorf("Verify() error = %v, want nil", err)
			}
		})
	}
}

func TestVerifyRejectsAKeyThatDoesNotMatchTheThumbprint(t *testing.T) {
	t.Parallel()

	clock := &testClock{now: testNow}
	request := defaultRequest()
	request.Thumbprint = ecThumbprint(&otherECKey().PublicKey)

	verifier := newTestVerifier(clock)
	err := verifier.Verify(t.Context(), ecProof(t, testProofClaims(testNow)), request)

	if !errors.Is(err, ErrMismatch) {
		t.Errorf("Verify() error = %v, want %v", err, ErrMismatch)
	}
}

func TestVerifyRejectsAMismatchedRequest(t *testing.T) {
	t.Parallel()

	clock := &testClock{now: testNow}

	tests := map[string]struct {
		claims  func() map[string]any
		request func() Request
	}{
		"an ath for another token": {
			claims: func() map[string]any {
				claims := testProofClaims(testNow)
				claims["ath"] = athFor("another-token")

				return claims
			},
			request: defaultRequest,
		},
		"another access token": {
			claims: func() map[string]any { return testProofClaims(testNow) },
			request: func() Request {
				request := defaultRequest()
				request.AccessToken = "another-token"

				return request
			},
		},
		"a GET where the request is POST": {
			claims: func() map[string]any {
				claims := testProofClaims(testNow)
				claims["htm"] = "GET"

				return claims
			},
			request: defaultRequest,
		},
		"another URL": {
			claims: func() map[string]any {
				claims := testProofClaims(testNow)
				claims["htu"] = "https://gateway.example.test/greet.v1.GreetService/Ping"

				return claims
			},
			request: defaultRequest,
		},
		"a URL with a query": {
			claims: func() map[string]any {
				claims := testProofClaims(testNow)
				claims["htu"] = testURL + "?debug=1"

				return claims
			},
			request: defaultRequest,
		},
		"a URL with a fragment": {
			claims: func() map[string]any {
				claims := testProofClaims(testNow)
				claims["htu"] = testURL + "#fragment"

				return claims
			},
			request: defaultRequest,
		},
		"another request URL": {
			claims: func() map[string]any { return testProofClaims(testNow) },
			request: func() Request {
				request := defaultRequest()
				request.URL = "https://api.example.test/greet.v1.GreetService/Greet"

				return request
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			verifier := newTestVerifier(clock)
			err := verifier.Verify(t.Context(), ecProof(t, test.claims()), test.request())

			if !errors.Is(err, ErrMismatch) {
				t.Errorf("Verify() error = %v, want %v", err, ErrMismatch)
			}
		})
	}
}

func TestVerifyChecksTheIssuedAtWindow(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		iat     any
		wantErr bool
	}{
		"now":                   {iat: testNow.Unix(), wantErr: false},
		"at the past boundary":  {iat: testNow.Add(-DefaultClockSkew).Unix(), wantErr: false},
		"at the future edge":    {iat: testNow.Add(DefaultClockSkew).Unix(), wantErr: false},
		"too old":               {iat: testNow.Add(-DefaultClockSkew - time.Second).Unix(), wantErr: true},
		"too far in the future": {iat: testNow.Add(DefaultClockSkew + time.Second).Unix(), wantErr: true},
		"a string":              {iat: fmt.Sprintf("%d", testNow.Unix()), wantErr: true},
		"missing":               {iat: nil, wantErr: true},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			claims := testProofClaims(testNow)
			if test.iat == nil {
				delete(claims, "iat")
			} else {
				claims["iat"] = test.iat
			}

			clock := &testClock{now: testNow}
			verifier := newTestVerifier(clock)
			err := verifier.Verify(t.Context(), ecProof(t, claims), defaultRequest())

			if test.wantErr && !errors.Is(err, ErrInvalid) {
				t.Errorf("Verify() error = %v, want %v", err, ErrInvalid)
			}

			if !test.wantErr && err != nil {
				t.Errorf("Verify() error = %v, want nil", err)
			}
		})
	}
}

func TestVerifyRejectsReplayedProofsUntilTheTTLExpires(t *testing.T) {
	t.Parallel()

	clock := &testClock{now: testNow}
	verifier := NewVerifier(Config{
		Clock:          clock.Now,
		ClockSkew:      10 * time.Minute,
		ReplayTTL:      DefaultReplayTTL,
		ReplayCapacity: 0,
	})
	proof := ecProof(t, testProofClaims(testNow))
	request := defaultRequest()

	if err := verifier.Verify(t.Context(), proof, request); err != nil {
		t.Fatalf("Verify() error = %v, want nil", err)
	}

	if err := verifier.Verify(t.Context(), proof, request); !errors.Is(err, ErrReplay) {
		t.Errorf("Verify() replay error = %v, want %v", err, ErrReplay)
	}

	clock.now = testNow.Add(DefaultReplayTTL - time.Second)

	if err := verifier.Verify(t.Context(), proof, request); !errors.Is(err, ErrReplay) {
		t.Errorf("Verify() before the TTL error = %v, want %v", err, ErrReplay)
	}

	clock.now = testNow.Add(DefaultReplayTTL)

	if err := verifier.Verify(t.Context(), proof, request); err != nil {
		t.Errorf("Verify() after the TTL error = %v, want nil", err)
	}
}

func TestVerifyKeepsTheReplayCacheBounded(t *testing.T) {
	t.Parallel()

	clock := &testClock{now: testNow}
	verifier := NewVerifier(Config{
		Clock:          clock.Now,
		ClockSkew:      10 * time.Minute,
		ReplayTTL:      DefaultReplayTTL,
		ReplayCapacity: 2,
	})
	request := defaultRequest()

	proofs := make([]string, 0, 3)

	for index, jti := range []string{"jti-1", "jti-2", "jti-3"} {
		claims := testProofClaims(testNow)
		claims["jti"] = jti

		proofs = append(proofs, ecProof(t, claims))
		clock.now = testNow.Add(time.Duration(index) * time.Second)

		if err := verifier.Verify(t.Context(), proofs[index], request); err != nil {
			t.Fatalf("Verify(%s) error = %v, want nil", jti, err)
		}
	}

	verifier.mu.Lock()
	size := len(verifier.seen)
	verifier.mu.Unlock()

	if size > 2 {
		t.Errorf("replay cache size = %d, want at most 2", size)
	}

	clock.now = testNow.Add(4 * time.Second)

	if err := verifier.Verify(t.Context(), proofs[1], request); !errors.Is(err, ErrReplay) {
		t.Errorf("Verify(jti-2) error = %v, want %v", err, ErrReplay)
	}

	if err := verifier.Verify(t.Context(), proofs[0], request); err != nil {
		t.Errorf("Verify(evicted jti-1) error = %v, want nil", err)
	}
}

func TestVerifyRejectsInvalidHeaders(t *testing.T) {
	t.Parallel()

	clock := &testClock{now: testNow}

	tests := map[string]map[string]any{
		"a missing typ": {
			"alg": "ES256",
			"jwk": ecJWK(&testECKey().PublicKey),
		},
		"another typ": {
			"typ": "jwt",
			"alg": "ES256",
			"jwk": ecJWK(&testECKey().PublicKey),
		},
		"alg none": {
			"typ": "dpop+jwt",
			"alg": "none",
			"jwk": ecJWK(&testECKey().PublicKey),
		},
		"alg HS256": {
			"typ": "dpop+jwt",
			"alg": "HS256",
			"jwk": ecJWK(&testECKey().PublicKey),
		},
		"alg RS512": {
			"typ": "dpop+jwt",
			"alg": "RS512",
			"jwk": rsaJWK(&testRSAKey().PublicKey),
		},
		"no jwk": {
			"typ": "dpop+jwt",
			"alg": "ES256",
		},
		"a jwk that is not an object": {
			"typ": "dpop+jwt",
			"alg": "ES256",
			"jwk": []any{"EC"},
		},
		"an EC jwk with a private key": {
			"typ": "dpop+jwt",
			"alg": "ES256",
			"jwk": func() map[string]any {
				jwk := ecJWK(&testECKey().PublicKey)
				jwk["d"] = "private"

				return jwk
			}(),
		},
		"an RSA jwk with a private key": {
			"typ": "dpop+jwt",
			"alg": "RS256",
			"jwk": func() map[string]any {
				jwk := rsaJWK(&testRSAKey().PublicKey)
				jwk["d"] = "private"

				return jwk
			}(),
		},
		"a symmetric jwk": {
			"typ": "dpop+jwt",
			"alg": "ES256",
			"jwk": map[string]any{"kty": "oct", "k": "secret"},
		},
		"an EC jwk on another curve": {
			"typ": "dpop+jwt",
			"alg": "ES256",
			"jwk": func() map[string]any {
				jwk := ecJWK(&testECKey().PublicKey)
				jwk["crv"] = "P-384"

				return jwk
			}(),
		},
		"an EC jwk without x": {
			"typ": "dpop+jwt",
			"alg": "ES256",
			"jwk": func() map[string]any {
				jwk := ecJWK(&testECKey().PublicKey)
				delete(jwk, "x")

				return jwk
			}(),
		},
		"an EC jwk with a short coordinate": {
			"typ": "dpop+jwt",
			"alg": "ES256",
			"jwk": func() map[string]any {
				jwk := ecJWK(&testECKey().PublicKey)
				jwk["x"] = "AAAA"

				return jwk
			}(),
		},
		"an EC jwk with a point off the curve": {
			"typ": "dpop+jwt",
			"alg": "ES256",
			"jwk": func() map[string]any {
				jwk := ecJWK(&testECKey().PublicKey)
				jwk["y"] = b64(make([]byte, 32))

				return jwk
			}(),
		},
		"an EC jwk with use other than sig": {
			"typ": "dpop+jwt",
			"alg": "ES256",
			"jwk": func() map[string]any {
				jwk := ecJWK(&testECKey().PublicKey)
				jwk["use"] = "enc"

				return jwk
			}(),
		},
		"a weak RSA jwk": {
			"typ": "dpop+jwt",
			"alg": "RS256",
			"jwk": func() map[string]any {
				weak, err := rsa.GenerateKey(rand.Reader, 1024)
				if err != nil {
					t.Fatalf("GenerateKey() error = %v, want nil", err)
				}

				return rsaJWK(&weak.PublicKey)
			}(),
		},
		"an RSA jwk with a small exponent": {
			"typ": "dpop+jwt",
			"alg": "RS256",
			"jwk": func() map[string]any {
				jwk := rsaJWK(&testRSAKey().PublicKey)
				jwk["e"] = "AQ"

				return jwk
			}(),
		},
	}

	for name, header := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			proof := signProof(t, testECKey(), header, testProofClaims(testNow))

			verifier := newTestVerifier(clock)
			err := verifier.Verify(t.Context(), proof, defaultRequest())

			if !errors.Is(err, ErrInvalid) {
				t.Errorf("Verify() error = %v, want %v", err, ErrInvalid)
			}
		})
	}
}

func TestVerifyRejectsAnAlgorithmThatDoesNotMatchTheKey(t *testing.T) {
	t.Parallel()

	clock := &testClock{now: testNow}

	tests := map[string]struct {
		proof   string
		request Request
	}{
		"an ES256 header with an RSA jwk": {
			proof: signProof(
				t,
				testRSAKey(),
				testProofHeader("ES256", rsaJWK(&testRSAKey().PublicKey)),
				testProofClaims(testNow),
			),
			request: Request{
				Method:      testMethod,
				URL:         testURL,
				AccessToken: testToken,
				Thumbprint:  rsaThumbprint(&testRSAKey().PublicKey),
			},
		},
		"an RS256 header with an EC jwk": {
			proof: signProof(
				t,
				testECKey(),
				testProofHeader("RS256", ecJWK(&testECKey().PublicKey)),
				testProofClaims(testNow),
			),
			request: defaultRequest(),
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			verifier := newTestVerifier(clock)
			err := verifier.Verify(t.Context(), test.proof, test.request)

			if !errors.Is(err, ErrInvalid) {
				t.Errorf("Verify() error = %v, want %v", err, ErrInvalid)
			}
		})
	}
}

func TestVerifyRejectsMalformedProofs(t *testing.T) {
	t.Parallel()

	clock := &testClock{now: testNow}
	valid := ecProof(t, testProofClaims(testNow))

	tests := map[string]string{
		"empty":           "",
		"not three parts": "abcdef",
		"an empty header": "." + valid,
		"a bad header":    "not-base64." + valid,
		"a bad payload":   valid[:len(valid)-1],
		"a bad signature": valid + "!",
		"a truncated payload": func() string {
			header, _, _ := splitProof(valid)

			return header + ".e30."
		}(),
	}

	for name, proof := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			verifier := newTestVerifier(clock)
			err := verifier.Verify(t.Context(), proof, defaultRequest())

			if !errors.Is(err, ErrInvalid) {
				t.Errorf("Verify() error = %v, want %v", err, ErrInvalid)
			}
		})
	}
}

func TestVerifyRejectsBadSignatures(t *testing.T) {
	t.Parallel()

	clock := &testClock{now: testNow}
	header := testProofHeader("ES256", ecJWK(&testECKey().PublicKey))

	tests := map[string]string{
		"a signature by another key": signProof(t, otherECKey(), header, testProofClaims(testNow)),
		"a tampered signature": func() string {
			proof := ecProof(t, testProofClaims(testNow))
			index := len(proof) - 10

			replacement := byte('B')
			if proof[index] == 'B' {
				replacement = 'C'
			}

			return proof[:index] + string(replacement) + proof[index+1:]
		}(),
	}

	for name, proof := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			verifier := newTestVerifier(clock)
			err := verifier.Verify(t.Context(), proof, defaultRequest())

			if !errors.Is(err, ErrInvalid) {
				t.Errorf("Verify() error = %v, want %v", err, ErrInvalid)
			}
		})
	}
}

func TestVerifyRejectsMissingOrMistypedClaims(t *testing.T) {
	t.Parallel()

	clock := &testClock{now: testNow}

	tests := map[string]func(map[string]any){
		"missing jti":    func(claims map[string]any) { delete(claims, "jti") },
		"empty jti":      func(claims map[string]any) { claims["jti"] = "" },
		"numeric jti":    func(claims map[string]any) { claims["jti"] = 1 },
		"missing htm":    func(claims map[string]any) { delete(claims, "htm") },
		"empty htm":      func(claims map[string]any) { claims["htm"] = "" },
		"missing htu":    func(claims map[string]any) { delete(claims, "htu") },
		"numeric htu":    func(claims map[string]any) { claims["htu"] = 1 },
		"missing ath":    func(claims map[string]any) { delete(claims, "ath") },
		"empty ath":      func(claims map[string]any) { claims["ath"] = "" },
		"missing iat":    func(claims map[string]any) { delete(claims, "iat") },
		"boolean iat":    func(claims map[string]any) { claims["iat"] = true },
		"an array claim": func(claims map[string]any) { claims["jti"] = []string{"a"} },
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			claims := testProofClaims(testNow)
			mutate(claims)

			verifier := newTestVerifier(clock)
			err := verifier.Verify(t.Context(), ecProof(t, claims), defaultRequest())

			if !errors.Is(err, ErrInvalid) {
				t.Errorf("Verify() error = %v, want %v", err, ErrInvalid)
			}
		})
	}
}

func splitProof(proof string) (string, string, string) {
	for index := range len(proof) {
		if proof[index] == '.' {
			return proof[:index], "", proof[index+1:]
		}
	}

	return proof, "", ""
}
