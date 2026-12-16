package dpop

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultClockSkew is how far the proof iat may be from the verifier clock.
	DefaultClockSkew = 30 * time.Second
	// DefaultReplayTTL is how long a proof jti stays remembered.
	DefaultReplayTTL = 5 * time.Minute
	// DefaultReplayCapacity bounds the number of remembered jti values.
	DefaultReplayCapacity = 65536

	maxProofSize   = 16 * 1024
	maxNumericDate = 1e12
	algorithmES256 = "ES256"
	algorithmRS256 = "RS256"
	proofType      = "dpop+jwt"
)

var (
	ErrInvalid  = errors.New("dpop: the proof is invalid")
	ErrMismatch = errors.New("dpop: the proof does not match the request")
	ErrReplay   = errors.New("dpop: the proof was already used")
)

type Config struct {
	Clock          func() time.Time
	ClockSkew      time.Duration
	ReplayTTL      time.Duration
	ReplayCapacity int
}

type Request struct {
	Method      string
	URL         string
	AccessToken string
	Thumbprint  string
}

type Verifier struct {
	now            func() time.Time
	clockSkew      time.Duration
	replayTTL      time.Duration
	replayCapacity int

	mu   sync.Mutex
	seen map[string]time.Time
}

func NewVerifier(config Config) *Verifier {
	clock := config.Clock
	if clock == nil {
		clock = time.Now
	}

	skew := config.ClockSkew
	if skew <= 0 {
		skew = DefaultClockSkew
	}

	replayTTL := config.ReplayTTL
	if replayTTL <= 0 {
		replayTTL = DefaultReplayTTL
	}

	capacity := config.ReplayCapacity
	if capacity <= 0 {
		capacity = DefaultReplayCapacity
	}

	return &Verifier{
		now:            clock,
		clockSkew:      skew,
		replayTTL:      replayTTL,
		replayCapacity: capacity,
		mu:             sync.Mutex{},
		seen:           make(map[string]time.Time),
	}
}

func (v *Verifier) Verify(_ context.Context, proof string, request Request) error {
	if proof == "" || len(proof) > maxProofSize {
		return fmt.Errorf("%w: the proof is empty or too large", ErrInvalid)
	}

	parts := strings.Split(proof, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return fmt.Errorf("%w: the proof is not a compact JWS", ErrInvalid)
	}

	header, err := parseHeader(parts[0])
	if err != nil {
		return err
	}

	key, thumbprint, err := parsePublicJWK(header.jwk)
	if err != nil {
		return err
	}

	if subtle.ConstantTimeCompare([]byte(thumbprint), []byte(request.Thumbprint)) != 1 {
		return fmt.Errorf("%w: the proof key does not match cnf.jkt", ErrMismatch)
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("%w: the signature is not base64url", ErrInvalid)
	}

	if err := verifySignature(header.alg, key, parts[0]+"."+parts[1], signature); err != nil {
		return err
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("%w: the payload is not base64url", ErrInvalid)
	}

	claims, err := parseClaims(payload)
	if err != nil {
		return err
	}

	now := v.now()

	if err := checkClaims(claims, request, now, v.clockSkew); err != nil {
		return err
	}

	return v.recordJTI(claims.jti, now)
}

type proofHeader struct {
	typ string
	alg string
	jwk json.RawMessage
}

func parseHeader(encoded string) (proofHeader, error) {
	var zero proofHeader

	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return zero, fmt.Errorf("%w: the header is not base64url", ErrInvalid)
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return zero, fmt.Errorf("%w: the header is not a JSON object", ErrInvalid)
	}

	typ, ok := jsonString(fields, "typ")
	if !ok || !strings.EqualFold(typ, proofType) {
		return zero, fmt.Errorf("%w: typ must be %q", ErrInvalid, proofType)
	}

	alg, ok := jsonString(fields, "alg")
	if !ok {
		return zero, fmt.Errorf("%w: alg is missing", ErrInvalid)
	}

	if alg != algorithmES256 && alg != algorithmRS256 {
		return zero, fmt.Errorf("%w: alg %q is not supported", ErrInvalid, alg)
	}

	jwk, ok := fields["jwk"]
	if !ok || len(jwk) == 0 {
		return zero, fmt.Errorf("%w: jwk is missing", ErrInvalid)
	}

	return proofHeader{typ: typ, alg: alg, jwk: jwk}, nil
}

type proofClaims struct {
	jti string
	htm string
	htu string
	iat float64
	ath string
}

func parseClaims(payload []byte) (proofClaims, error) {
	var zero proofClaims

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return zero, fmt.Errorf("%w: the payload is not a JSON object", ErrInvalid)
	}

	jti, ok := jsonString(fields, "jti")
	if !ok {
		return zero, fmt.Errorf("%w: jti must be a non-empty string", ErrInvalid)
	}

	htm, ok := jsonString(fields, "htm")
	if !ok {
		return zero, fmt.Errorf("%w: htm must be a non-empty string", ErrInvalid)
	}

	htu, ok := jsonString(fields, "htu")
	if !ok {
		return zero, fmt.Errorf("%w: htu must be a non-empty string", ErrInvalid)
	}

	ath, ok := jsonString(fields, "ath")
	if !ok {
		return zero, fmt.Errorf("%w: ath must be a non-empty string", ErrInvalid)
	}

	iat, ok := jsonNumber(fields, "iat")
	if !ok {
		return zero, fmt.Errorf("%w: iat must be a number", ErrInvalid)
	}

	return proofClaims{jti: jti, htm: htm, htu: htu, iat: iat, ath: ath}, nil
}

func checkClaims(claims proofClaims, request Request, now time.Time, skew time.Duration) error {
	if !strings.EqualFold(claims.htm, request.Method) {
		return fmt.Errorf("%w: htm does not match the request method", ErrMismatch)
	}

	if strings.ContainsAny(claims.htu, "?#") || subtle.ConstantTimeCompare([]byte(claims.htu), []byte(request.URL)) != 1 {
		return fmt.Errorf("%w: htu does not match the request URL", ErrMismatch)
	}

	seconds := math.Floor(claims.iat)
	issuedAt := time.Unix(int64(seconds), int64((claims.iat-seconds)*float64(time.Second)))

	if issuedAt.Before(now.Add(-skew)) || issuedAt.After(now.Add(skew)) {
		return fmt.Errorf("%w: iat is outside the allowed window", ErrInvalid)
	}

	digest := sha256.Sum256([]byte(request.AccessToken))
	expected := base64.RawURLEncoding.EncodeToString(digest[:])

	if subtle.ConstantTimeCompare([]byte(claims.ath), []byte(expected)) != 1 {
		return fmt.Errorf("%w: ath does not match the access token", ErrMismatch)
	}

	return nil
}

func (v *Verifier) recordJTI(jti string, now time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	for recorded, expiry := range v.seen {
		if !now.Before(expiry) {
			delete(v.seen, recorded)
		}
	}

	if expiry, exists := v.seen[jti]; exists && now.Before(expiry) {
		return fmt.Errorf("%w: jti was already presented", ErrReplay)
	}

	for len(v.seen) >= v.replayCapacity {
		oldest := ""

		var oldestExpiry time.Time

		for recorded, expiry := range v.seen {
			if oldest == "" || expiry.Before(oldestExpiry) {
				oldest = recorded
				oldestExpiry = expiry
			}
		}

		delete(v.seen, oldest)
	}

	v.seen[jti] = now.Add(v.replayTTL)

	return nil
}

func verifySignature(alg string, key crypto.PublicKey, signingInput string, signature []byte) error {
	digest := sha256.Sum256([]byte(signingInput))

	switch alg {
	case algorithmES256:
		public, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: the key is not an EC key", ErrInvalid)
		}

		const coordinateSize = 32
		if len(signature) != 2*coordinateSize {
			return fmt.Errorf("%w: the ES256 signature has the wrong length", ErrInvalid)
		}

		r := new(big.Int).SetBytes(signature[:coordinateSize])
		s := new(big.Int).SetBytes(signature[coordinateSize:])

		if !ecdsa.Verify(public, digest[:], r, s) {
			return fmt.Errorf("%w: the signature does not verify", ErrInvalid)
		}

		return nil
	case algorithmRS256:
		public, ok := key.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: the key is not an RSA key", ErrInvalid)
		}

		if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature); err != nil {
			return fmt.Errorf("%w: the signature does not verify", ErrInvalid)
		}

		return nil
	default:
		return fmt.Errorf("%w: alg %q is not supported", ErrInvalid, alg)
	}
}

func jsonString(fields map[string]json.RawMessage, name string) (string, bool) {
	value, present := fields[name]
	if !present {
		return "", false
	}

	var text string
	if err := json.Unmarshal(value, &text); err != nil || text == "" {
		return "", false
	}

	return text, true
}

func jsonNumber(fields map[string]json.RawMessage, name string) (float64, bool) {
	value, present := fields[name]
	if !present {
		return 0, false
	}

	var parsed any

	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.UseNumber()

	if err := decoder.Decode(&parsed); err != nil {
		return 0, false
	}

	number, ok := parsed.(json.Number)
	if !ok {
		return 0, false
	}

	seconds, err := strconv.ParseFloat(number.String(), 64)
	if err != nil || math.IsNaN(seconds) || math.IsInf(seconds, 0) || math.Abs(seconds) > maxNumericDate {
		return 0, false
	}

	return seconds, true
}
