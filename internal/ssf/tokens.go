package ssf

import (
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"

	"oauth2-server/internal/utils"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type setError struct {
	Code        string
	Description string
}

func (e *setError) Error() string {
	return e.Description
}

func signSET(priv *rsa.PrivateKey, claims jwt.MapClaims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodPS256, claims)
	token.Header["typ"] = SETTypeHeader
	token.Header["kid"] = utils.ComputeKIDFromPublicKey(&priv.PublicKey)
	return token.SignedString(priv)
}

func buildSETClaims(issuer string, audience interface{}, streamID, eventType string, payload map[string]interface{}, subID map[string]interface{}) jwt.MapClaims {
	if payload == nil {
		payload = map[string]interface{}{}
	}
	claims := jwt.MapClaims{
		"iss":    issuer,
		"iat":    nowUnix(),
		"jti":    uuid.NewString(),
		"aud":    audience,
		"txn":    uuid.NewString(),
		"events": map[string]interface{}{eventType: payload},
	}
	if subID != nil {
		claims["sub_id"] = subID
	} else if eventType == VerificationEvent || eventType == StreamUpdatedEvent {
		claims["sub_id"] = map[string]interface{}{"format": "opaque", "id": streamID}
	}
	return claims
}

func parseUnverified(compact string) (jwt.MapClaims, map[string]interface{}, error) {
	parser := jwt.NewParser()
	token, _, err := parser.ParseUnverified(compact, jwt.MapClaims{})
	if err != nil {
		return nil, nil, &setError{Code: "invalid_request", Description: "SET cannot be parsed"}
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, nil, &setError{Code: "invalid_request", Description: "SET claims are invalid"}
	}
	return claims, token.Header, nil
}

func verifySET(compact string, keys jwksDocument, expectedIssuer, expectedAudience string) (jwt.MapClaims, error) {
	claims, header, err := parseUnverified(compact)
	if err != nil {
		return nil, err
	}
	if typ, _ := header["typ"].(string); typ != "" && !strings.EqualFold(typ, SETTypeHeader) && !strings.EqualFold(typ, "JWT") {
		return nil, &setError{Code: "invalid_request", Description: "SET typ must be secevent+jwt"}
	}
	kid, _ := header["kid"].(string)
	key, err := rsaKeyFromJWKS(keys, kid)
	if err != nil {
		return nil, err
	}
	parsed, err := jwt.Parse(compact, func(t *jwt.Token) (interface{}, error) {
		switch t.Method.(type) {
		case *jwt.SigningMethodRSA, *jwt.SigningMethodRSAPSS:
			return key, nil
		default:
			return nil, fmt.Errorf("unexpected signing method")
		}
	}, jwt.WithoutClaimsValidation())
	if err != nil || parsed == nil || !parsed.Valid {
		return nil, &setError{Code: "invalid_key", Description: "SET signature is invalid"}
	}
	iss, _ := claims["iss"].(string)
	if iss == "" || (expectedIssuer != "" && iss != expectedIssuer) {
		return nil, &setError{Code: "invalid_issuer", Description: "SET issuer does not match the transmitter"}
	}
	if expectedAudience != "" && !audienceContains(claims["aud"], expectedAudience) {
		return nil, &setError{Code: "invalid_audience", Description: "SET audience does not match this receiver"}
	}
	if _, ok := claims["jti"].(string); !ok || claims["jti"] == "" {
		return nil, &setError{Code: "invalid_request", Description: "SET jti is required"}
	}
	if _, ok := claims["iat"]; !ok {
		return nil, &setError{Code: "invalid_request", Description: "SET iat is required"}
	}
	events, _ := claims["events"].(map[string]interface{})
	if len(events) == 0 {
		return nil, &setError{Code: "invalid_request", Description: "SET events claim is required"}
	}
	return claims, nil
}

func rsaKeyFromJWKS(keys jwksDocument, kid string) (*rsa.PublicKey, error) {
	var match *jwk
	for i := range keys.Keys {
		k := &keys.Keys[i]
		if kid != "" && k.Kid != kid {
			continue
		}
		if k.Kty != "RSA" {
			continue
		}
		match = k
		if kid != "" {
			break
		}
	}
	if match == nil {
		return nil, &setError{Code: "invalid_key", Description: "SET signing key is not in the transmitter JWKS"}
	}
	nBytes, err := jwt.NewParser().DecodeSegment(match.N)
	if err != nil {
		return nil, &setError{Code: "invalid_key", Description: "JWKS modulus is invalid"}
	}
	eBytes, err := jwt.NewParser().DecodeSegment(match.E)
	if err != nil {
		return nil, &setError{Code: "invalid_key", Description: "JWKS exponent is invalid"}
	}
	e := 0
	for _, b := range eBytes {
		e = e<<8 + int(b)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}, nil
}

func audienceContains(aud interface{}, want string) bool {
	switch v := aud.(type) {
	case string:
		return v == want
	case []interface{}:
		for _, item := range v {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	case []string:
		for _, s := range v {
			if s == want {
				return true
			}
		}
	}
	return false
}

func eventTypes(claims jwt.MapClaims) []string {
	events, _ := claims["events"].(map[string]interface{})
	out := make([]string, 0, len(events))
	for k := range events {
		out = append(out, k)
	}
	return out
}

func eventPayload(claims jwt.MapClaims, eventType string) map[string]interface{} {
	events, _ := claims["events"].(map[string]interface{})
	payload, _ := events[eventType].(map[string]interface{})
	if payload == nil {
		return map[string]interface{}{}
	}
	return payload
}

func subjectID(claims jwt.MapClaims) map[string]interface{} {
	if sub, ok := claims["sub_id"].(map[string]interface{}); ok {
		return sub
	}
	return nil
}

func decodeJSONObject(raw []byte) (map[string]interface{}, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("request body is required")
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("request body cannot be parsed")
	}
	if parsed == nil {
		return nil, fmt.Errorf("request body must be a JSON object")
	}
	return parsed, nil
}
