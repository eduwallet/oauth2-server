package ssf

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"oauth2-server/internal/utils"

	"github.com/golang-jwt/jwt/v5"
)

func newTestService(t *testing.T) (*Service, *rsa.PrivateKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService()
	svc.FallbackIssuer = "https://as.example"
	svc.APIKey = "test-api-key"
	svc.GetPrivateKey = func(context.Context) (interface{}, error) { return priv, nil }
	return svc, priv
}

func authHeader() http.Header {
	h := make(http.Header)
	h.Set("Authorization", "Bearer test-api-key")
	h.Set("Content-Type", "application/json")
	return h
}

func TestMetadataAdvertisesTransmitter(t *testing.T) {
	svc, _ := newTestService(t)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/ssf-configuration", nil)
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var meta transmitterMetadata
	if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Issuer != "https://as.example" || meta.SpecVersion != "1_0" {
		t.Fatalf("unexpected metadata: %+v", meta)
	}
	if meta.ConfigurationEndpoint != "https://as.example/ssf/streams" {
		t.Fatalf("configuration_endpoint %s", meta.ConfigurationEndpoint)
	}
}

func TestStreamAuthAndCRUD(t *testing.T) {
	svc, _ := newTestService(t)

	missing := httptest.NewRecorder()
	svc.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/ssf/streams", nil))
	if missing.Code != http.StatusUnauthorized || missing.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("missing auth: %d %s", missing.Code, missing.Header().Get("WWW-Authenticate"))
	}

	invalidReq := httptest.NewRequest(http.MethodGet, "/ssf/streams", nil)
	invalidReq.Header.Set("Authorization", "Bearer wrong")
	invalid := httptest.NewRecorder()
	svc.ServeHTTP(invalid, invalidReq)
	if invalid.Code != http.StatusUnauthorized || !strings.Contains(invalid.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("invalid auth: %d %s", invalid.Code, invalid.Header().Get("WWW-Authenticate"))
	}

	query := httptest.NewRecorder()
	svc.ServeHTTP(query, httptest.NewRequest(http.MethodGet, "/ssf/streams?access_token=test-api-key", nil))
	if query.Code != http.StatusUnauthorized {
		t.Fatalf("query token status %d", query.Code)
	}

	createReq := httptest.NewRequest(http.MethodPost, "/ssf/streams", strings.NewReader(`{"description":"demo"}`))
	createReq.Header = authHeader()
	created := httptest.NewRecorder()
	svc.ServeHTTP(created, createReq)
	if created.Code != http.StatusCreated {
		t.Fatalf("create status %d body %s", created.Code, created.Body.String())
	}
	var stream map[string]interface{}
	if err := json.Unmarshal(created.Body.Bytes(), &stream); err != nil {
		t.Fatal(err)
	}
	streamID, _ := stream["stream_id"].(string)
	delivery, _ := stream["delivery"].(map[string]interface{})
	if delivery["method"] != DeliveryMethodPoll {
		t.Fatalf("default delivery %#v", delivery)
	}

	readReq := httptest.NewRequest(http.MethodGet, "/ssf/streams?stream_id="+streamID, nil)
	readReq.Header = authHeader()
	read := httptest.NewRecorder()
	svc.ServeHTTP(read, readReq)
	if read.Code != http.StatusOK {
		t.Fatalf("read status %d", read.Code)
	}

	patchReq := httptest.NewRequest(http.MethodPatch, "/ssf/streams", strings.NewReader(`{"stream_id":"`+streamID+`","description":"updated"}`))
	patchReq.Header = authHeader()
	patched := httptest.NewRecorder()
	svc.ServeHTTP(patched, patchReq)
	if patched.Code != http.StatusOK {
		t.Fatalf("patch status %d %s", patched.Code, patched.Body.String())
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/ssf/streams?stream_id="+streamID, nil)
	delReq.Header = authHeader()
	deleted := httptest.NewRecorder()
	svc.ServeHTTP(deleted, delReq)
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("delete status %d", deleted.Code)
	}
}

func TestVerificationPollSET(t *testing.T) {
	svc, priv := newTestService(t)
	createReq := httptest.NewRequest(http.MethodPost, "/ssf/streams", strings.NewReader(`{"events_requested":["`+CAEPSessionRevoked+`"]}`))
	createReq.Header = authHeader()
	created := httptest.NewRecorder()
	svc.ServeHTTP(created, createReq)
	var stream map[string]interface{}
	_ = json.Unmarshal(created.Body.Bytes(), &stream)
	streamID := stream["stream_id"].(string)

	verifyReq := httptest.NewRequest(http.MethodPost, "/ssf/verify", strings.NewReader(`{"stream_id":"`+streamID+`","state":"abc"}`))
	verifyReq.Header = authHeader()
	verify := httptest.NewRecorder()
	svc.ServeHTTP(verify, verifyReq)
	if verify.Code != http.StatusNoContent {
		t.Fatalf("verify status %d", verify.Code)
	}

	pollReq := httptest.NewRequest(http.MethodPost, "/ssf/poll?stream_id="+streamID, strings.NewReader(`{"returnImmediately":true}`))
	pollReq.Header = authHeader()
	poll := httptest.NewRecorder()
	svc.ServeHTTP(poll, pollReq)
	if poll.Code != http.StatusOK {
		t.Fatalf("poll status %d %s", poll.Code, poll.Body.String())
	}
	var pollBody struct {
		Sets map[string]string `json:"sets"`
	}
	if err := json.Unmarshal(poll.Body.Bytes(), &pollBody); err != nil {
		t.Fatal(err)
	}
	if len(pollBody.Sets) == 0 {
		t.Fatal("expected verification SET")
	}
	var compact string
	for _, v := range pollBody.Sets {
		compact = v
	}
	parsed, err := jwt.Parse(compact, func(token *jwt.Token) (interface{}, error) {
		return &priv.PublicKey, nil
	})
	if err != nil || !parsed.Valid {
		t.Fatalf("SET signature: %v", err)
	}
	if parsed.Header["typ"] != SETTypeHeader {
		t.Fatalf("typ %#v", parsed.Header["typ"])
	}
	if parsed.Header["kid"] != utils.ComputeKIDFromPublicKey(&priv.PublicKey) {
		t.Fatalf("kid %#v", parsed.Header["kid"])
	}
	claims := parsed.Claims.(jwt.MapClaims)
	if _, ok := claims["exp"]; ok {
		t.Fatal("verification SET must not include exp")
	}
	if _, ok := claims["sub"]; ok {
		t.Fatal("verification SET must not include sub")
	}
}

func TestReceiverPushVerificationAndSessionRevoked(t *testing.T) {
	transmitter, priv := newTestService(t)
	receiver, _ := newTestService(t)
	revoked := make(chan string, 1)
	receiver.RevokeSubject = func(_ context.Context, subject, email string) error {
		revoked <- subject
		return nil
	}

	txSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/jwks.json" {
			kid := utils.ComputeKIDFromPublicKey(&priv.PublicKey)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"keys": []map[string]interface{}{{
					"kty": "RSA",
					"kid": kid,
					"alg": "PS256",
					"n":   utils.EncodeBigIntToBase64URL(priv.N),
					"e":   utils.EncodeBigIntToBase64URL(big.NewInt(int64(priv.E))),
				}},
			})
			return
		}
		transmitter.ServeHTTP(w, r)
	}))
	defer txSrv.Close()
	transmitter.FallbackIssuer = txSrv.URL
	transmitter.BaseURL = func(*http.Request) string { return txSrv.URL }

	rxSrv := httptest.NewServer(receiver)
	defer rxSrv.Close()
	receiver.FallbackIssuer = rxSrv.URL
	receiver.BaseURL = func(*http.Request) string { return rxSrv.URL }

	connectBody, _ := json.Marshal(map[string]interface{}{
		"issuer":       txSrv.URL,
		"audience":     rxSrv.URL,
		"access_token": "test-api-key",
		"delivery":     "push",
	})
	connectReq := httptest.NewRequest(http.MethodPost, "/ssf/receiver/connect", bytes.NewReader(connectBody))
	connectReq.Header = authHeader()
	connect := httptest.NewRecorder()
	receiver.ServeHTTP(connect, connectReq)
	if connect.Code != http.StatusCreated {
		t.Fatalf("connect status %d %s", connect.Code, connect.Body.String())
	}

	verified := false
	for i := 0; i < 40; i++ {
		subs := receiver.store.listSubscriptions()
		if len(subs) == 1 && subs[0].Verified {
			verified = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !verified {
		t.Fatalf("receiver did not verify stream: %+v", receiver.store.listSubscriptions())
	}

	transmitter.EmitCAEP(CAEPSessionRevoked, "user-1", "", "disabled")
	select {
	case subject := <-revoked:
		if subject != "user-1" {
			t.Fatalf("revoked %q", subject)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for session revoke")
	}

	bad := httptest.NewRequest(http.MethodPost, "/ssf/events", strings.NewReader("not-a-jwt"))
	bad.Header.Set("Content-Type", "application/secevent+jwt")
	badRec := httptest.NewRecorder()
	receiver.ServeHTTP(badRec, bad)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid SET status %d", badRec.Code)
	}
	if badRec.Header().Get("Content-Language") != "en" {
		t.Fatal("missing Content-Language")
	}
	var errBody map[string]string
	_ = json.Unmarshal(badRec.Body.Bytes(), &errBody)
	if errBody["err"] == "" || errBody["description"] == "" {
		t.Fatalf("error body %#v", errBody)
	}
}
