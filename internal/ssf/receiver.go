package ssf

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type connectRequest struct {
	Issuer          string                   `json:"issuer"`
	Audience        string                   `json:"audience"`
	AccessToken     string                   `json:"access_token"`
	TokenURL        string                   `json:"token_url"`
	ClientID        string                   `json:"client_id"`
	ClientSecret    string                   `json:"client_secret"`
	Delivery        string                   `json:"delivery"`
	Subjects        []map[string]interface{} `json:"subjects"`
	EventsRequested []string                 `json:"events_requested"`
	Description     string                   `json:"description"`
}

func (s *Service) handleReceiverAdmin(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateAdmin(w, r) {
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/ssf/receiver")
	path = strings.Trim(path, "/")
	if path == "" || path == "subscriptions" || path == "connect" {
		switch r.Method {
		case http.MethodGet:
			s.listReceiverSubscriptions(w)
		case http.MethodPost:
			s.connectReceiver(w, r)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}
	parts := strings.Split(path, "/")
	id := parts[0]
	if id == "subscriptions" && len(parts) > 1 {
		id = parts[1]
		parts = parts[1:]
	}
	sub := s.store.getSubscription(id)
	if sub == nil {
		writeError(w, http.StatusNotFound, "unknown subscription")
		return
	}
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}
	switch {
	case action == "" && r.Method == http.MethodGet:
		s.readRemoteStream(w, sub)
	case action == "" && r.Method == http.MethodPatch:
		s.updateRemoteStream(w, r, sub, false)
	case action == "" && r.Method == http.MethodPut:
		s.updateRemoteStream(w, r, sub, true)
	case action == "" && r.Method == http.MethodDelete:
		s.deleteRemoteStream(w, sub)
	case action == "verify" && r.Method == http.MethodPost:
		s.verifyRemoteStream(w, r, sub)
	case action == "status" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		s.remoteStatus(w, r, sub)
	case action == "subjects" && r.Method == http.MethodPost:
		s.remoteSubject(w, r, sub, strings.HasSuffix(r.URL.Path, "/add") || r.URL.Query().Get("op") != "remove")
	case strings.HasPrefix(action, "subjects"):
		s.remoteSubjectPath(w, r, sub, action)
	default:
		writeError(w, http.StatusNotFound, "unknown receiver operation")
	}
}

func (s *Service) authenticateAdmin(w http.ResponseWriter, r *http.Request) bool {
	if s.APIKey == "" {
		return true
	}
	if key := r.Header.Get("X-API-Key"); key != "" && key == s.APIKey {
		return true
	}
	token, invalid, query := bearerToken(r)
	if query {
		unauthorized(w, false, "Access tokens must not be sent in the URI query")
		return false
	}
	if token == s.APIKey {
		return true
	}
	if token == "" && !invalid {
		unauthorized(w, false, "Authorization required")
		return false
	}
	unauthorized(w, true, "Invalid access token")
	return false
}

func (s *Service) listReceiverSubscriptions(w http.ResponseWriter) {
	subs := s.store.listSubscriptions()
	out := make([]map[string]interface{}, 0, len(subs))
	for _, sub := range subs {
		out = append(out, publicSubscription(sub))
	}
	writeJSON(w, http.StatusOK, out)
}

func publicSubscription(sub *subscription) map[string]interface{} {
	return map[string]interface{}{
		"id":        sub.ID,
		"issuer":    sub.Issuer,
		"audience":  sub.Audience,
		"stream_id": sub.StreamID,
		"delivery":  sub.Delivery,
		"verified":  sub.Verified,
		"stream":    sub.Stream,
	}
}

func (s *Service) connectReceiver(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "request body cannot be parsed")
		return
	}
	var req connectRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeError(w, http.StatusBadRequest, "request body cannot be parsed")
		return
	}
	sub, err := s.Connect(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, publicSubscription(sub))
}

func (s *Service) Connect(ctx context.Context, req connectRequest) (*subscription, error) {
	req.Issuer = strings.TrimRight(strings.TrimSpace(req.Issuer), "/")
	if req.Issuer == "" {
		return nil, fmt.Errorf("issuer is required")
	}
	if req.Audience == "" {
		req.Audience = s.FallbackIssuer
	}
	if req.Delivery == "" {
		req.Delivery = "push"
	}
	if req.Delivery != "push" && req.Delivery != "poll" && req.Delivery != DeliveryMethodPush && req.Delivery != DeliveryMethodPoll {
		return nil, fmt.Errorf("delivery must be push or poll")
	}
	if req.Delivery == "push" {
		req.Delivery = DeliveryMethodPush
	}
	if req.Delivery == "poll" {
		req.Delivery = DeliveryMethodPoll
	}
	if len(req.EventsRequested) == 0 {
		req.EventsRequested = []string{CAEPSessionRevoked, CAEPCredentialChange, CAEPDeviceCompliance, CAEPRiskLevelChange}
	}

	sub := &subscription{
		ID:              newID(),
		Issuer:          req.Issuer,
		Audience:        req.Audience,
		AccessToken:     req.AccessToken,
		TokenURL:        req.TokenURL,
		ClientID:        req.ClientID,
		ClientSecret:    req.ClientSecret,
		Delivery:        req.Delivery,
		Subjects:        req.Subjects,
		EventsRequested: req.EventsRequested,
		SeenJTIs:        map[string]struct{}{},
	}
	if err := s.ensureReceiverToken(ctx, sub); err != nil {
		return nil, err
	}
	meta, err := s.fetchMetadata(ctx, sub)
	if err != nil {
		return nil, err
	}
	if strings.TrimRight(meta.Issuer, "/") != req.Issuer {
		return nil, fmt.Errorf("transmitter metadata issuer does not match configured issuer")
	}
	sub.Metadata = meta
	jwks, err := s.fetchJWKS(ctx, meta.JWKSURI)
	if err != nil {
		return nil, err
	}
	sub.JWKS = jwks

	delivery := map[string]interface{}{"method": req.Delivery}
	if req.Delivery == DeliveryMethodPush {
		sub.PushAuth = "Bearer " + uuid.NewString()
		delivery["endpoint_url"] = strings.TrimRight(s.FallbackIssuer, "/") + "/ssf/events"
		delivery["authorization_header"] = sub.PushAuth
	}
	body := map[string]interface{}{
		"aud":              req.Audience,
		"events_requested": req.EventsRequested,
		"delivery":         delivery,
	}
	if req.Description != "" {
		body["description"] = req.Description
	}
	created, status, err := s.transmitterJSON(ctx, sub, http.MethodPost, meta.ConfigurationEndpoint, body)
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return nil, fmt.Errorf("stream create failed with status %d", status)
	}
	iss, _ := created["iss"].(string)
	if strings.TrimRight(iss, "/") != req.Issuer {
		streamID, _ := created["stream_id"].(string)
		if streamID != "" && meta.ConfigurationEndpoint != "" {
			_, _, _ = s.transmitterJSON(ctx, sub, http.MethodDelete, meta.ConfigurationEndpoint+"?stream_id="+url.QueryEscape(streamID), nil)
		}
		return nil, fmt.Errorf("created stream iss does not match transmitter issuer")
	}
	streamID, _ := created["stream_id"].(string)
	if streamID == "" {
		return nil, fmt.Errorf("stream create response missing stream_id")
	}
	sub.StreamID = streamID
	sub.Stream = created
	if sub.Metadata.PollEndpoint == "" {
		if delivery, ok := created["delivery"].(map[string]interface{}); ok {
			if endpoint, _ := delivery["endpoint_url"].(string); endpoint != "" && req.Delivery == DeliveryMethodPoll {
				sub.Metadata.PollEndpoint = endpoint
			}
		}
	}
	s.store.saveSubscription(sub)

	for _, subject := range req.Subjects {
		if meta.AddSubjectEndpoint == "" {
			break
		}
		_, _, _ = s.transmitterJSON(ctx, sub, http.MethodPost, meta.AddSubjectEndpoint, map[string]interface{}{
			"stream_id": streamID,
			"subject":   subject,
		})
	}
	if err := s.requestVerification(ctx, sub, ""); err != nil {
		s.logf("SSF receiver verification request failed: %v", err)
	}
	if req.Delivery == DeliveryMethodPoll {
		sub.stopPoll = make(chan struct{})
		go s.pollLoop(sub.ID)
	}
	return sub, nil
}

func (s *Service) requestVerification(ctx context.Context, sub *subscription, state string) error {
	if sub.Metadata.VerificationEndpoint == "" {
		return fmt.Errorf("transmitter has no verification_endpoint")
	}
	if state == "" {
		state = uuid.NewString()
	}
	sub.PendingState = state
	s.store.saveSubscription(sub)
	_, status, err := s.transmitterJSON(ctx, sub, http.MethodPost, sub.Metadata.VerificationEndpoint, map[string]interface{}{
		"stream_id": sub.StreamID,
		"state":     state,
	})
	if err != nil {
		return err
	}
	if status != http.StatusNoContent && status != http.StatusOK {
		return fmt.Errorf("verification request failed with status %d", status)
	}
	return nil
}

func (s *Service) readRemoteStream(w http.ResponseWriter, sub *subscription) {
	got, status, err := s.transmitterJSON(context.Background(), sub, http.MethodGet, sub.Metadata.ConfigurationEndpoint+"?stream_id="+url.QueryEscape(sub.StreamID), nil)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if status != http.StatusOK {
		writeError(w, status, "transmitter stream read failed")
		return
	}
	sub.Stream = got
	s.store.saveSubscription(sub)
	writeJSON(w, http.StatusOK, publicSubscription(sub))
}

func (s *Service) updateRemoteStream(w http.ResponseWriter, r *http.Request, sub *subscription, replace bool) {
	raw, err := readBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "request body cannot be parsed")
		return
	}
	body, err := decodeJSONObject(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body["stream_id"] = sub.StreamID
	method := http.MethodPatch
	if replace {
		method = http.MethodPut
	}
	got, status, err := s.transmitterJSON(r.Context(), sub, method, sub.Metadata.ConfigurationEndpoint, body)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if status != http.StatusOK {
		writeError(w, status, "transmitter stream update failed")
		return
	}
	sub.Stream = got
	s.store.saveSubscription(sub)
	writeJSON(w, http.StatusOK, publicSubscription(sub))
}

func (s *Service) deleteRemoteStream(w http.ResponseWriter, sub *subscription) {
	if sub.stopPoll != nil {
		close(sub.stopPoll)
		sub.stopPoll = nil
	}
	_, _, _ = s.transmitterJSON(context.Background(), sub, http.MethodDelete, sub.Metadata.ConfigurationEndpoint+"?stream_id="+url.QueryEscape(sub.StreamID), nil)
	s.store.deleteSubscription(sub.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) verifyRemoteStream(w http.ResponseWriter, r *http.Request, sub *subscription) {
	state := ""
	raw, _ := readBody(r)
	if len(raw) > 0 {
		if body, err := decodeJSONObject(raw); err == nil {
			state, _ = body["state"].(string)
		}
	}
	if err := s.requestVerification(r.Context(), sub, state); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) remoteStatus(w http.ResponseWriter, r *http.Request, sub *subscription) {
	endpoint := sub.Metadata.StatusEndpoint
	if endpoint == "" {
		writeError(w, http.StatusBadRequest, "transmitter has no status_endpoint")
		return
	}
	if r.Method == http.MethodGet {
		got, status, err := s.transmitterJSON(r.Context(), sub, http.MethodGet, endpoint+"?stream_id="+url.QueryEscape(sub.StreamID), nil)
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, status, got)
		return
	}
	raw, err := readBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "request body cannot be parsed")
		return
	}
	body, err := decodeJSONObject(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body["stream_id"] = sub.StreamID
	got, status, err := s.transmitterJSON(r.Context(), sub, http.MethodPost, endpoint, body)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, status, got)
}

func (s *Service) remoteSubject(w http.ResponseWriter, r *http.Request, sub *subscription, add bool) {
	raw, err := readBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "request body cannot be parsed")
		return
	}
	body, err := decodeJSONObject(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	endpoint := sub.Metadata.AddSubjectEndpoint
	if !add {
		endpoint = sub.Metadata.RemoveSubjectEndpoint
	}
	if endpoint == "" {
		writeError(w, http.StatusBadRequest, "transmitter has no subject endpoint")
		return
	}
	body["stream_id"] = sub.StreamID
	_, status, err := s.transmitterJSON(r.Context(), sub, http.MethodPost, endpoint, body)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	w.WriteHeader(status)
}

func (s *Service) remoteSubjectPath(w http.ResponseWriter, r *http.Request, sub *subscription, action string) {
	add := strings.Contains(action, "add") || strings.HasSuffix(r.URL.Path, "/add")
	if strings.Contains(r.URL.Path, "/remove") || strings.Contains(action, "remove") {
		add = false
	}
	s.remoteSubject(w, r, sub, add)
}

func (s *Service) handlePushEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	raw, err := readBody(r)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		writeSETError(w, &setError{Code: "invalid_request", Description: "SET body is required"})
		return
	}
	compact := strings.TrimSpace(string(raw))
	claims, _, err := parseUnverified(compact)
	if err != nil {
		writeSETError(w, err)
		return
	}
	iss, _ := claims["iss"].(string)
	sub := s.matchPushSubscription(r, iss, claims)
	if sub == nil {
		writeSETError(w, &setError{Code: "authentication_failed", Description: "no matching receiver subscription"})
		return
	}
	if sub.PushAuth != "" && r.Header.Get("Authorization") != sub.PushAuth {
		writeSETError(w, &setError{Code: "authentication_failed", Description: "push authorization failed"})
		return
	}
	if err := s.ingestSET(r.Context(), sub, compact); err != nil {
		writeSETError(w, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Service) matchPushSubscription(r *http.Request, iss string, claims jwt.MapClaims) *subscription {
	auth := r.Header.Get("Authorization")
	for _, sub := range s.store.subscriptionsForPush() {
		if sub.PushAuth != "" && auth == sub.PushAuth {
			return sub
		}
	}
	for _, sub := range s.store.subscriptionsForPush() {
		if iss != "" && strings.TrimRight(sub.Issuer, "/") == strings.TrimRight(iss, "/") {
			if audienceContains(claims["aud"], sub.Audience) || sub.Audience == "" {
				return sub
			}
		}
	}
	return nil
}

func (s *Service) ingestSET(ctx context.Context, sub *subscription, compact string) error {
	claims, err := verifySET(compact, sub.JWKS, sub.Issuer, sub.Audience)
	if err != nil {
		return err
	}
	jti, _ := claims["jti"].(string)
	if _, seen := sub.SeenJTIs[jti]; seen {
		return nil
	}
	if err := s.validateVerification(sub, claims); err != nil {
		return err
	}
	sub.SeenJTIs[jti] = struct{}{}
	s.store.saveSubscription(sub)
	s.applyEvent(ctx, claims)
	return nil
}

func (s *Service) validateVerification(sub *subscription, claims jwt.MapClaims) error {
	for _, eventType := range eventTypes(claims) {
		if eventType != VerificationEvent {
			continue
		}
		payload := eventPayload(claims, VerificationEvent)
		if sub.PendingState != "" {
			state, _ := payload["state"].(string)
			if state != sub.PendingState {
				return &setError{Code: "invalid_state", Description: "verification state does not match"}
			}
		}
		subID := subjectID(claims)
		if subID != nil {
			id, _ := subID["id"].(string)
			format, _ := subID["format"].(string)
			if format != "" && format != "opaque" {
				return &setError{Code: "invalid_request", Description: "verification subject must be opaque"}
			}
			if id != "" && sub.StreamID != "" && id != sub.StreamID {
				return &setError{Code: "invalid_request", Description: "verification subject does not match stream"}
			}
		}
		sub.Verified = true
		sub.PendingState = ""
	}
	return nil
}

func (s *Service) applyEvent(ctx context.Context, claims jwt.MapClaims) {
	for _, eventType := range eventTypes(claims) {
		switch eventType {
		case CAEPSessionRevoked, CAEPCredentialChange, CAEPRiskLevelChange:
			subject, email := subjectsFromEvent(claims, eventPayload(claims, eventType))
			if s.RevokeSubject != nil {
				if err := s.RevokeSubject(ctx, subject, email); err != nil {
					s.logf("SSF receiver revoke failed: %v", err)
				}
			}
		}
	}
}

func subjectsFromEvent(claims jwt.MapClaims, payload map[string]interface{}) (string, string) {
	candidates := []map[string]interface{}{subjectID(claims)}
	if sub, ok := payload["subject"].(map[string]interface{}); ok {
		candidates = append(candidates, sub)
	}
	var subject, email string
	for _, sub := range candidates {
		if sub == nil {
			continue
		}
		if v, ok := sub["sub"].(string); ok && v != "" {
			subject = v
		}
		if v, ok := sub["email"].(string); ok && v != "" {
			email = v
		}
		if v, ok := sub["id"].(string); ok && subject == "" {
			subject = v
		}
	}
	return subject, email
}

func pollEndpoint(sub *subscription) string {
	if sub == nil {
		return ""
	}
	endpoint := sub.Metadata.PollEndpoint
	if delivery, ok := sub.Stream["delivery"].(map[string]interface{}); ok {
		if streamEndpoint, _ := delivery["endpoint_url"].(string); streamEndpoint != "" {
			endpoint = streamEndpoint
		}
	}
	if endpoint == "" || sub.StreamID == "" {
		return endpoint
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return endpoint
	}
	query := parsed.Query()
	if query.Get("stream_id") == "" {
		query.Set("stream_id", sub.StreamID)
		parsed.RawQuery = query.Encode()
	}
	return parsed.String()
}

func (s *Service) pollLoop(id string) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	sub := s.store.getSubscription(id)
	if sub == nil {
		return
	}
	stop := sub.stopPoll
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			s.pollOnce(id)
		}
	}
}

func (s *Service) pollOnce(id string) {
	sub := s.store.getSubscription(id)
	if sub == nil || sub.Metadata.PollEndpoint == "" && sub.Stream == nil {
		return
	}
	endpoint := pollEndpoint(sub)
	if endpoint == "" {
		return
	}
	acks := []string{}
	setErrs := map[string]interface{}{}
	body := map[string]interface{}{
		"stream_id":         sub.StreamID,
		"maxEvents":         10,
		"returnImmediately": true,
	}
	got, status, err := s.transmitterJSON(context.Background(), sub, http.MethodPost, endpoint, body)
	if err != nil || status != http.StatusOK {
		return
	}
	sets, _ := got["sets"].(map[string]interface{})
	for jti, compactVal := range sets {
		compact, _ := compactVal.(string)
		if err := s.ingestSET(context.Background(), sub, compact); err != nil {
			code := "invalid_request"
			desc := err.Error()
			if se, ok := err.(*setError); ok {
				code = se.Code
				desc = se.Description
			}
			setErrs[jti] = map[string]string{"err": code, "description": desc}
			continue
		}
		acks = append(acks, jti)
	}
	if len(acks) == 0 && len(setErrs) == 0 {
		return
	}
	_, _, _ = s.transmitterJSON(context.Background(), sub, http.MethodPost, endpoint, map[string]interface{}{
		"stream_id":         sub.StreamID,
		"ack":               acks,
		"setErrs":           setErrs,
		"returnImmediately": true,
		"maxEvents":         0,
	})
}

func (s *Service) fetchMetadata(ctx context.Context, sub *subscription) (transmitterMetadata, error) {
	var meta transmitterMetadata
	endpoint := strings.TrimRight(sub.Issuer, "/") + "/.well-known/ssf-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return meta, err
	}
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return meta, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return meta, fmt.Errorf("transmitter metadata status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		return meta, err
	}
	if meta.Issuer == "" || meta.ConfigurationEndpoint == "" || meta.JWKSURI == "" {
		return meta, fmt.Errorf("transmitter metadata is incomplete")
	}
	return meta, nil
}

func (s *Service) fetchJWKS(ctx context.Context, jwksURI string) (jwksDocument, error) {
	var doc jwksDocument
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return doc, err
	}
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return doc, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return doc, fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return doc, err
	}
	return doc, nil
}

func (s *Service) transmitterJSON(ctx context.Context, sub *subscription, method, endpoint string, body interface{}) (map[string]interface{}, int, error) {
	if err := s.ensureReceiverToken(ctx, sub); err != nil {
		return nil, 0, err
	}
	parsed, status, err := s.doTransmitterJSON(ctx, sub, method, endpoint, body)
	if status == http.StatusUnauthorized {
		sub.AccessToken = ""
		if err := s.ensureReceiverToken(ctx, sub); err != nil {
			return parsed, status, err
		}
		return s.doTransmitterJSON(ctx, sub, method, endpoint, body)
	}
	return parsed, status, err
}

func (s *Service) doTransmitterJSON(ctx context.Context, sub *subscription, method, endpoint string, body interface{}) (map[string]interface{}, int, error) {
	var reader io.Reader
	if body != nil && method != http.MethodGet && method != http.MethodDelete {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, 0, err
	}
	if sub.AccessToken != "" {
		req.Header.Set("Authorization", "Bearer "+sub.AccessToken)
	}
	if reader != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]interface{}{}, resp.StatusCode, nil
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		var arr []map[string]interface{}
		if err2 := json.Unmarshal(raw, &arr); err2 == nil {
			return map[string]interface{}{"streams": arr}, resp.StatusCode, nil
		}
		return nil, resp.StatusCode, fmt.Errorf("transmitter response cannot be parsed")
	}
	return parsed, resp.StatusCode, nil
}

func (s *Service) ensureReceiverToken(ctx context.Context, sub *subscription) error {
	if sub.AccessToken != "" {
		return nil
	}
	if sub.TokenURL == "" || sub.ClientID == "" {
		return fmt.Errorf("access_token or client credentials are required")
	}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("scope", "ssf.read ssf.manage")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(sub.ClientID, sub.ClientSecret)
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var tokenResp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return err
	}
	if tokenResp.AccessToken == "" {
		return fmt.Errorf("token endpoint did not return an access_token")
	}
	sub.AccessToken = tokenResp.AccessToken
	return nil
}

func (s *Service) StartConfiguredReceivers(ctx context.Context) {
	for _, cfg := range s.ConfiguredReceivers {
		go func(cfg ReceiverConfig) {
			_, err := s.Connect(ctx, connectRequest{
				Issuer:          cfg.Issuer,
				Audience:        cfg.Audience,
				AccessToken:     cfg.AccessToken,
				TokenURL:        cfg.TokenURL,
				ClientID:        cfg.ClientID,
				ClientSecret:    cfg.ClientSecret,
				Delivery:        cfg.Delivery,
				Subjects:        cfg.Subjects,
				EventsRequested: cfg.EventsRequested,
			})
			if err != nil {
				s.logf("SSF receiver connect to %s failed: %v", cfg.Issuer, err)
			}
		}(cfg)
	}
}
