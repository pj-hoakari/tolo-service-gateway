package dpop

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
)

const (
	minimumRSAKeySize  = 2048
	p256CoordinateSize = 32
)

var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

func parsePublicJWK(raw json.RawMessage) (crypto.PublicKey, string, error) {
	var zeroKey crypto.PublicKey

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return zeroKey, "", fmt.Errorf("%w: jwk is not a JSON object", ErrInvalid)
	}

	for _, member := range privateJWKMembers {
		if _, present := fields[member]; present {
			return zeroKey, "", fmt.Errorf("%w: jwk contains the private member %s", ErrInvalid, member)
		}
	}

	if use, present := fields["use"]; present {
		var text string
		if err := json.Unmarshal(use, &text); err != nil || text != "sig" {
			return zeroKey, "", fmt.Errorf("%w: jwk use must be sig", ErrInvalid)
		}
	}

	keyType, ok := jsonString(fields, "kty")
	if !ok {
		return zeroKey, "", fmt.Errorf("%w: jwk kty is missing", ErrInvalid)
	}

	switch keyType {
	case "EC":
		return parseECJWK(fields)
	case "RSA":
		return parseRSAJWK(fields)
	default:
		return zeroKey, "", fmt.Errorf("%w: jwk kty %q is not supported", ErrInvalid, keyType)
	}
}

func parseECJWK(fields map[string]json.RawMessage) (*ecdsa.PublicKey, string, error) {
	curve, ok := jsonString(fields, "crv")
	if !ok || curve != "P-256" {
		return nil, "", fmt.Errorf("%w: EC jwk crv must be P-256", ErrInvalid)
	}

	xEncoded, x, err := decodeMember(fields, "x")
	if err != nil {
		return nil, "", err
	}

	yEncoded, y, err := decodeMember(fields, "y")
	if err != nil {
		return nil, "", err
	}

	if len(x) != p256CoordinateSize || len(y) != p256CoordinateSize {
		return nil, "", fmt.Errorf("%w: EC jwk coordinate has the wrong length", ErrInvalid)
	}

	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, append(x, y...)...))
	if err != nil {
		return nil, "", fmt.Errorf("%w: EC jwk is not a valid P-256 public key", ErrInvalid)
	}

	canonical, err := json.Marshal(struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}{Crv: "P-256", Kty: "EC", X: xEncoded, Y: yEncoded})
	if err != nil {
		return nil, "", fmt.Errorf("%w: cannot encode the EC thumbprint", ErrInvalid)
	}

	return key, thumbprint(canonical), nil
}

func parseRSAJWK(fields map[string]json.RawMessage) (*rsa.PublicKey, string, error) {
	nEncoded, modulusBytes, err := decodeMember(fields, "n")
	if err != nil {
		return nil, "", err
	}

	eEncoded, exponentBytes, err := decodeMember(fields, "e")
	if err != nil {
		return nil, "", err
	}

	if len(modulusBytes) == 0 || modulusBytes[0] == 0 {
		return nil, "", fmt.Errorf("%w: RSA jwk modulus is not minimally encoded", ErrInvalid)
	}

	if len(exponentBytes) == 0 || (len(exponentBytes) > 1 && exponentBytes[0] == 0) {
		return nil, "", fmt.Errorf("%w: RSA jwk exponent is not minimally encoded", ErrInvalid)
	}

	modulus := new(big.Int).SetBytes(modulusBytes)
	if modulus.BitLen() < minimumRSAKeySize {
		return nil, "", fmt.Errorf("%w: RSA jwk modulus is too small", ErrInvalid)
	}

	exponent := new(big.Int).SetBytes(exponentBytes)
	if !exponent.IsInt64() || exponent.Int64() < 3 || exponent.Int64() > math.MaxInt32 {
		return nil, "", fmt.Errorf("%w: RSA jwk exponent is out of range", ErrInvalid)
	}

	key := &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}

	canonical, err := json.Marshal(struct {
		E   string `json:"e"`
		Kty string `json:"kty"`
		N   string `json:"n"`
	}{E: eEncoded, Kty: "RSA", N: nEncoded})
	if err != nil {
		return nil, "", fmt.Errorf("%w: cannot encode the RSA thumbprint", ErrInvalid)
	}

	return key, thumbprint(canonical), nil
}

func decodeMember(fields map[string]json.RawMessage, name string) (string, []byte, error) {
	encoded, ok := jsonString(fields, name)
	if !ok {
		return "", nil, fmt.Errorf("%w: jwk %s is missing", ErrInvalid, name)
	}

	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", nil, fmt.Errorf("%w: jwk %s is not base64url", ErrInvalid, name)
	}

	if base64.RawURLEncoding.EncodeToString(decoded) != encoded {
		return "", nil, fmt.Errorf("%w: jwk %s is not canonically encoded", ErrInvalid, name)
	}

	return encoded, decoded, nil
}

func thumbprint(canonicalJSON []byte) string {
	digest := sha256.Sum256(canonicalJSON)

	return base64.RawURLEncoding.EncodeToString(digest[:])
}
