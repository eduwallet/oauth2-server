package ssf

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (s *Service) issuer(r *http.Request) string {
	if s.BaseURL != nil {
		if base := strings.TrimRight(s.BaseURL(r), "/"); base != "" {
			return base
		}
	}
	return strings.TrimRight(s.FallbackIssuer, "/")
}

func (s *Service) metadata(r *http.Request) transmitterMetadata {
	base := s.issuer(r)
	return transmitterMetadata{
		SpecVersion:              "1_0",
		Issuer:                   base,
		JWKSURI:                  base + "/.well-known/jwks.json",
		DeliveryMethodsSupported: []string{DeliveryMethodPush, DeliveryMethodPoll},
		ConfigurationEndpoint:    base + "/ssf/streams",
		StatusEndpoint:           base + "/ssf/status",
		AddSubjectEndpoint:       base + "/ssf/subjects:add",
		RemoveSubjectEndpoint:    base + "/ssf/subjects:remove",
		VerificationEndpoint:     base + "/ssf/verify",
		PollEndpoint:             base + "/ssf/poll",
		AuthorizationSchemes:     []map[string]interface{}{{"spec_urn": "urn:ietf:rfc:6749"}},
		DefaultSubjects:          "ALL",
		EventsSupported:          eventsSupported(),
	}
}

func (s *Service) authenticateTransmitter(w http.ResponseWriter, r *http.Request) (string, bool) {
	token, invalidScheme, queryToken := bearerToken(r)
	if queryToken {
		unauthorized(w, false, "Access tokens must not be sent in the URI query")
		return "", false
	}
	if token == "" && !invalidScheme && r.Header.Get("Authorization") == "" {
		unauthorized(w, false, "Authorization required")
		return "", false
	}
	if invalidScheme || token == "" {
		unauthorized(w, true, "Bearer token required")
		return "", false
	}
	if s.APIKey != "" && token == s.APIKey {
		return token, true
	}
	if s.TokenActive != nil && s.TokenActive(r.Context(), token) {
		return token, true
	}
	unauthorized(w, true, "Invalid access token")
	return "", false
}

func (s *Service) handleMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.metadata(r))
}

func (s *Service) handleStreams(w http.ResponseWriter, r *http.Request) {
	receiver, ok := s.authenticateTransmitter(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		id := r.URL.Query().Get("stream_id")
		if id != "" {
			st := s.store.getStreamForReceiver(id, receiver)
			if st == nil {
				writeError(w, http.StatusNotFound, "unknown stream")
				return
			}
			writeJSON(w, http.StatusOK, publicStream(st))
			return
		}
		list := s.store.listStreams(receiver)
		out := make([]map[string]interface{}, 0, len(list))
		for _, st := range list {
			out = append(out, publicStream(st))
		}
		writeJSON(w, http.StatusOK, out)
	case http.MethodDelete:
		id := r.URL.Query().Get("stream_id")
		if id == "" {
			writeError(w, http.StatusBadRequest, "stream_id is required")
			return
		}
		st := s.store.getStreamForReceiver(id, receiver)
		if st == nil {
			writeError(w, http.StatusNotFound, "unknown stream")
			return
		}
		s.store.deleteStream(id)
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPost, http.MethodPatch, http.MethodPut:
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
		if r.Method == http.MethodPost {
			st, err := s.buildStream(r, body, receiver, nil, false)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			s.store.saveStream(st)
			writeJSON(w, http.StatusCreated, publicStream(st))
			return
		}
		id := streamIDFrom(r, body)
		if id == "" {
			writeError(w, http.StatusBadRequest, "stream_id is required")
			return
		}
		existing := s.store.getStreamForReceiver(id, receiver)
		if existing == nil {
			writeError(w, http.StatusNotFound, "unknown stream")
			return
		}
		st, err := s.buildStream(r, body, receiver, existing, r.Method == http.MethodPut)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.store.saveStream(st)
		writeJSON(w, http.StatusOK, publicStream(st))
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Service) buildStream(r *http.Request, body map[string]interface{}, receiver string, existing *stream, replace bool) (*stream, error) {
	issuer := s.issuer(r)
	streamID := newID()
	if existing != nil {
		streamID = existing.StreamID
	}

	var description string
	var eventsRequested []string
	var deliveryIn interface{}
	if replace || existing == nil {
		if d, ok := body["description"]; ok && d != nil {
			ds, ok := d.(string)
			if !ok {
				return nil, errString("description must be a string")
			}
			description = ds
		}
		var err error
		eventsRequested, err = asStringSlice(body["events_requested"])
		if err != nil {
			return nil, errString("events_requested must be an array of strings")
		}
		deliveryIn = body["delivery"]
	} else {
		description = existing.Description
		if d, ok := body["description"]; ok {
			if d == nil {
				description = ""
			} else {
				ds, ok := d.(string)
				if !ok {
					return nil, errString("description must be a string")
				}
				description = ds
			}
		}
		eventsRequested = append([]string(nil), existing.EventsRequested...)
		if _, ok := body["events_requested"]; ok {
			var err error
			eventsRequested, err = asStringSlice(body["events_requested"])
			if err != nil {
				return nil, errString("events_requested must be an array of strings")
			}
		}
		if existing.Delivery != nil {
			deliveryIn = existing.Delivery
		}
		if d, ok := body["delivery"]; ok {
			deliveryIn = d
		}
	}

	delivery, err := s.normalizeDelivery(deliveryIn, streamID, issuer)
	if err != nil {
		return nil, err
	}

	supported := eventsSupported()
	supportedSet := map[string]struct{}{}
	for _, uri := range supported {
		supportedSet[uri] = struct{}{}
	}
	filtered := make([]string, 0, len(eventsRequested))
	for _, uri := range eventsRequested {
		if _, ok := supportedSet[uri]; ok {
			filtered = append(filtered, uri)
		}
	}
	delivered := filtered
	if len(eventsRequested) == 0 {
		delivered = append([]string(nil), supported...)
		filtered = []string{}
	}

	aud := interface{}(issuer)
	if existing != nil && existing.Aud != nil {
		aud = existing.Aud
	}
	if v, ok := body["aud"]; ok && v != nil {
		aud = v
	}

	st := &stream{
		StreamID:                streamID,
		Iss:                     issuer,
		Aud:                     aud,
		Description:             description,
		EventsSupported:         supported,
		EventsRequested:         filtered,
		EventsDelivered:         delivered,
		Delivery:                delivery,
		MinVerificationInterval: 0,
		receiver:                receiver,
		status:                  StatusEnabled,
	}
	if existing != nil {
		st.status = existing.status
		st.reason = existing.reason
		st.subjects = existing.subjects
		st.queue = existing.queue
		st.held = existing.held
		if st.status == "" {
			st.status = StatusEnabled
		}
	}
	return st, nil
}

func (s *Service) normalizeDelivery(deliveryIn interface{}, streamID, issuer string) (map[string]interface{}, error) {
	if deliveryIn == nil {
		return map[string]interface{}{
			"method":       DeliveryMethodPoll,
			"endpoint_url": issuer + "/ssf/poll?stream_id=" + streamID,
		}, nil
	}
	delivery, ok := deliveryIn.(map[string]interface{})
	if !ok {
		return nil, errString("delivery must be an object")
	}
	method, _ := delivery["method"].(string)
	if method == "" {
		method = DeliveryMethodPoll
	}
	if method != DeliveryMethodPush && method != DeliveryMethodPoll {
		return nil, errString("unsupported delivery method")
	}
	if method == DeliveryMethodPoll {
		return map[string]interface{}{
			"method":       DeliveryMethodPoll,
			"endpoint_url": issuer + "/ssf/poll?stream_id=" + streamID,
		}, nil
	}
	endpoint, _ := delivery["endpoint_url"].(string)
	if endpoint == "" {
		return nil, errString("push delivery requires endpoint_url")
	}
	if s.PushRequireTLS && strings.HasPrefix(strings.ToLower(endpoint), "http://") {
		return nil, errString("push endpoint_url must use https")
	}
	out := map[string]interface{}{
		"method":       DeliveryMethodPush,
		"endpoint_url": endpoint,
	}
	if auth, ok := delivery["authorization_header"]; ok && auth != nil {
		as, ok := auth.(string)
		if !ok || as == "" {
			return nil, errString("authorization_header must be a non-empty string")
		}
		out["authorization_header"] = as
	}
	return out, nil
}

func (s *Service) handleStatus(w http.ResponseWriter, r *http.Request) {
	receiver, ok := s.authenticateTransmitter(w, r)
	if !ok {
		return
	}
	body := map[string]interface{}{}
	if r.Method == http.MethodPost {
		raw, err := readBody(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "request body cannot be parsed")
			return
		}
		parsed, err := decodeJSONObject(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		body = parsed
	} else if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := streamIDFrom(r, body)
	if id == "" {
		writeError(w, http.StatusBadRequest, "stream_id is required")
		return
	}
	st := s.store.getStreamForReceiver(id, receiver)
	if st == nil {
		writeError(w, http.StatusNotFound, "unknown stream")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, statusDocument(st))
		return
	}
	newStatus, _ := body["status"].(string)
	if !validStatus(newStatus) {
		writeError(w, http.StatusBadRequest, "status must be enabled, paused, or disabled")
		return
	}
	reason := ""
	if v, ok := body["reason"]; ok && v != nil {
		rs, ok := v.(string)
		if !ok {
			writeError(w, http.StatusBadRequest, "reason must be a string")
			return
		}
		reason = rs
	}
	previous := st.status
	updated := s.store.updateStream(id, func(cur *stream) {
		cur.status = newStatus
		cur.reason = reason
	})
	switch newStatus {
	case StatusPaused:
		s.store.holdQueue(id)
	case StatusDisabled:
		s.store.dropQueues(id)
	case StatusEnabled:
		if previous == StatusPaused {
			s.store.releaseHeld(id)
		}
	}
	payload := map[string]interface{}{"status": newStatus}
	if reason != "" {
		payload["reason"] = reason
	}
	if updated != nil {
		s.emit(r, updated, StreamUpdatedEvent, payload, nil)
	}
	writeJSON(w, http.StatusOK, statusDocument(s.store.getStream(id)))
}

func (s *Service) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	receiver, ok := s.authenticateTransmitter(w, r)
	if !ok {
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
	id, _ := body["stream_id"].(string)
	if id == "" {
		writeError(w, http.StatusBadRequest, "stream_id is required")
		return
	}
	st := s.store.getStreamForReceiver(id, receiver)
	if st == nil {
		writeError(w, http.StatusNotFound, "unknown stream")
		return
	}
	payload := map[string]interface{}{}
	if v, ok := body["state"]; ok && v != nil {
		state, ok := v.(string)
		if !ok {
			writeError(w, http.StatusBadRequest, "state must be a string")
			return
		}
		payload["state"] = state
	}
	s.emit(r, st, VerificationEvent, payload, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleSubjects(w http.ResponseWriter, r *http.Request, add bool) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	receiver, ok := s.authenticateTransmitter(w, r)
	if !ok {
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
	id, _ := body["stream_id"].(string)
	subject, _ := body["subject"].(map[string]interface{})
	if id == "" {
		writeError(w, http.StatusBadRequest, "stream_id is required")
		return
	}
	if subject == nil {
		writeError(w, http.StatusBadRequest, "subject is required")
		return
	}
	st := s.store.getStreamForReceiver(id, receiver)
	if st == nil {
		writeError(w, http.StatusNotFound, "unknown stream")
		return
	}
	s.store.updateStream(id, func(cur *stream) {
		if add {
			cur.subjects = append(cur.subjects, subject)
			return
		}
		kept := cur.subjects[:0]
		encoded, _ := json.Marshal(subject)
		for _, existing := range cur.subjects {
			other, _ := json.Marshal(existing)
			if !bytes.Equal(encoded, other) {
				kept = append(kept, existing)
			}
		}
		cur.subjects = kept
	})
	if add {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handlePoll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	receiver, ok := s.authenticateTransmitter(w, r)
	if !ok {
		return
	}
	raw, _ := readBody(r)
	body := map[string]interface{}{}
	if len(raw) > 0 {
		parsed, err := decodeJSONObject(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		body = parsed
	}
	id := streamIDFrom(r, body)
	if id == "" {
		writeError(w, http.StatusBadRequest, "stream_id is required")
		return
	}
	st := s.store.getStreamForReceiver(id, receiver)
	if st == nil {
		writeError(w, http.StatusNotFound, "unknown stream")
		return
	}
	maxEvents := 10
	if v, ok := body["maxEvents"]; ok {
		n, ok := asInt(v)
		if !ok || n < 0 {
			writeError(w, http.StatusBadRequest, "maxEvents must be a non-negative integer")
			return
		}
		maxEvents = n
	}
	ack, err := asStringSlice(body["ack"])
	if body["ack"] != nil && err != nil {
		writeError(w, http.StatusBadRequest, "ack must be an array of jti strings")
		return
	}
	if setErrs, ok := body["setErrs"].(map[string]interface{}); ok {
		for jti := range setErrs {
			ack = append(ack, jti)
		}
	} else if body["setErrs"] != nil {
		writeError(w, http.StatusBadRequest, "setErrs must be an object")
		return
	}
	returnImmediately := false
	if v, ok := body["returnImmediately"]; ok {
		b, ok := v.(bool)
		if !ok {
			writeError(w, http.StatusBadRequest, "returnImmediately must be a boolean")
			return
		}
		returnImmediately = b
	}
	s.store.ack(id, ack)
	if st.status != "" && st.status != StatusEnabled {
		writeJSON(w, http.StatusOK, map[string]interface{}{"sets": map[string]string{}, "moreAvailable": false})
		return
	}
	result := s.pollResult(id, maxEvents)
	if len(result["sets"].(map[string]string)) > 0 || returnImmediately || maxEvents == 0 {
		writeJSON(w, http.StatusOK, result)
		return
	}
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
		current := s.store.getStreamForReceiver(id, receiver)
		if current == nil || (current.status != "" && current.status != StatusEnabled) {
			break
		}
		result = s.pollResult(id, maxEvents)
		if len(result["sets"].(map[string]string)) > 0 {
			writeJSON(w, http.StatusOK, result)
			return
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Service) pollResult(id string, maxEvents int) map[string]interface{} {
	items := s.store.peekQueue(id, maxEvents)
	sets := map[string]string{}
	for _, item := range items {
		sets[item.JTI] = item.Compact
	}
	more := false
	st := s.store.getStream(id)
	if st != nil && len(st.queue) > len(items) {
		more = true
	}
	return map[string]interface{}{"sets": sets, "moreAvailable": more}
}

func (s *Service) emit(r *http.Request, st *stream, eventType string, payload map[string]interface{}, subID map[string]interface{}) {
	if st == nil {
		return
	}
	if eventType != VerificationEvent && eventType != StreamUpdatedEvent {
		delivered := false
		for _, uri := range st.EventsDelivered {
			if uri == eventType {
				delivered = true
				break
			}
		}
		if !delivered {
			return
		}
	}
	issuer := st.Iss
	if issuer == "" {
		issuer = s.issuer(r)
	}
	claims := buildSETClaims(issuer, st.Aud, st.StreamID, eventType, payload, subID)
	priv, err := s.privateKey()
	if err != nil {
		s.logf("SSF sign failed: %v", err)
		return
	}
	compact, err := signSET(priv, claims)
	if err != nil {
		s.logf("SSF sign failed: %v", err)
		return
	}
	jti, _ := claims["jti"].(string)
	hold := st.status == StatusPaused
	if st.status == StatusDisabled {
		return
	}
	s.store.enqueue(st.StreamID, queuedSET{JTI: jti, Compact: compact}, hold)
	if !hold && deliveryMethod(st) == DeliveryMethodPush {
		go s.pushStream(st.StreamID)
	}
}

func (s *Service) EmitCAEP(eventType, subject, email, reason string) {
	subID := map[string]interface{}{"format": "iss_sub", "iss": s.FallbackIssuer, "sub": subject}
	if subject == "" && email != "" {
		subID = map[string]interface{}{"format": "email", "email": email}
	}
	payload := map[string]interface{}{
		"event_timestamp": nowUnix(),
	}
	if reason != "" {
		payload["reason_admin"] = map[string]interface{}{"en": reason}
	}
	if subject != "" {
		payload["subject"] = subID
	}
	for _, st := range s.store.allStreams() {
		s.emit(nil, st, eventType, payload, subID)
	}
}

func (s *Service) privateKey() (*rsa.PrivateKey, error) {
	if s.GetPrivateKey == nil {
		return nil, fmt.Errorf("no signing key")
	}
	key, err := s.GetPrivateKey(context.Background())
	if err != nil {
		return nil, err
	}
	priv, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("unsupported signing key type")
	}
	return priv, nil
}

func deliveryMethod(st *stream) string {
	if st == nil || st.Delivery == nil {
		return DeliveryMethodPoll
	}
	method, _ := st.Delivery["method"].(string)
	if method == "" {
		return DeliveryMethodPoll
	}
	return method
}

func (s *Service) pushStream(streamID string) {
	st := s.store.getStream(streamID)
	if st == nil || (st.status != "" && st.status != StatusEnabled) {
		return
	}
	endpoint, _ := st.Delivery["endpoint_url"].(string)
	if endpoint == "" {
		return
	}
	batch := s.store.popQueue(streamID, 100)
	if len(batch) == 0 {
		return
	}
	client := s.httpClient()
	failed := make([]queuedSET, 0)
	for _, item := range batch {
		req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(item.Compact))
		if err != nil {
			failed = append(failed, item)
			continue
		}
		req.Header.Set("Content-Type", "application/secevent+jwt")
		req.Header.Set("Accept", "application/json")
		if auth, ok := st.Delivery["authorization_header"].(string); ok && auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := client.Do(req)
		if err != nil {
			s.logf("SSF push failed: stream=%s jti=%s err=%v", streamID, item.JTI, err)
			failed = append(failed, item)
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			s.logf("SSF push rejected: stream=%s status=%d jti=%s", streamID, resp.StatusCode, item.JTI)
			failed = append(failed, item)
		}
	}
	if len(failed) > 0 {
		s.store.requeueFront(streamID, failed)
	}
}

func asInt(v interface{}) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), n == float64(int(n))
	case int:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	default:
		return 0, false
	}
}

func (s *Service) httpClient() *http.Client {
	if s.HTTPClient != nil {
		return s.HTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (s *Service) logf(format string, args ...interface{}) {
	if s.Log != nil {
		s.Log.Printf(format, args...)
	}
}
