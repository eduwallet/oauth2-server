package ssf

import (
	"sync"
	"time"

	"github.com/google/uuid"
)

type queuedSET struct {
	JTI     string
	Compact string
}

type stream struct {
	StreamID                string                 `json:"stream_id"`
	Iss                     string                 `json:"iss"`
	Aud                     interface{}            `json:"aud"`
	Description             string                 `json:"description,omitempty"`
	EventsSupported         []string               `json:"events_supported"`
	EventsRequested         []string               `json:"events_requested"`
	EventsDelivered         []string               `json:"events_delivered"`
	Delivery                map[string]interface{} `json:"delivery"`
	MinVerificationInterval int                    `json:"min_verification_interval"`
	receiver                string
	status                  string
	reason                  string
	subjects                []map[string]interface{}
	queue                   []queuedSET
	held                    []queuedSET
}

type subscription struct {
	ID              string
	Issuer          string
	Audience        string
	AccessToken     string
	TokenURL        string
	ClientID        string
	ClientSecret    string
	Delivery        string
	PushAuth        string
	StreamID        string
	Stream          map[string]interface{}
	Metadata        transmitterMetadata
	JWKS            jwksDocument
	PendingState    string
	Verified        bool
	Subjects        []map[string]interface{}
	EventsRequested []string
	SeenJTIs        map[string]struct{}
	stopPoll        chan struct{}
}

type transmitterMetadata struct {
	SpecVersion              string                   `json:"spec_version"`
	Issuer                   string                   `json:"issuer"`
	JWKSURI                  string                   `json:"jwks_uri"`
	DeliveryMethodsSupported []string                 `json:"delivery_methods_supported"`
	ConfigurationEndpoint    string                   `json:"configuration_endpoint"`
	StatusEndpoint           string                   `json:"status_endpoint"`
	AddSubjectEndpoint       string                   `json:"add_subject_endpoint"`
	RemoveSubjectEndpoint    string                   `json:"remove_subject_endpoint"`
	VerificationEndpoint     string                   `json:"verification_endpoint"`
	PollEndpoint             string                   `json:"poll_endpoint,omitempty"`
	AuthorizationSchemes     []map[string]interface{} `json:"authorization_schemes"`
	DefaultSubjects          string                   `json:"default_subjects"`
	EventsSupported          []string                 `json:"events_supported"`
}

type jwksDocument struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type memoryStore struct {
	mu            sync.Mutex
	streams       map[string]*stream
	subscriptions map[string]*subscription
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		streams:       make(map[string]*stream),
		subscriptions: make(map[string]*subscription),
	}
}

func newID() string {
	return uuid.NewString()
}

func (s *memoryStore) saveStream(st *stream) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.streams[st.StreamID] = st
}

func (s *memoryStore) getStream(id string) *stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneStream(s.streams[id])
}

func (s *memoryStore) getStreamForReceiver(id, receiver string) *stream {
	st := s.getStream(id)
	if st == nil || st.receiver != receiver {
		return nil
	}
	return st
}

func (s *memoryStore) listStreams(receiver string) []*stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*stream, 0)
	for _, st := range s.streams {
		if st.receiver == receiver {
			out = append(out, cloneStream(st))
		}
	}
	return out
}

func (s *memoryStore) allStreams() []*stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*stream, 0, len(s.streams))
	for _, st := range s.streams {
		out = append(out, cloneStream(st))
	}
	return out
}

func (s *memoryStore) deleteStream(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.streams, id)
}

func (s *memoryStore) updateStream(id string, fn func(*stream)) *stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.streams[id]
	if st == nil {
		return nil
	}
	fn(st)
	return cloneStream(st)
}

func (s *memoryStore) enqueue(id string, item queuedSET, hold bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.streams[id]
	if st == nil {
		return
	}
	if hold {
		st.held = append(st.held, item)
		return
	}
	st.queue = append(st.queue, item)
}

func (s *memoryStore) popQueue(id string, max int) []queuedSET {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.streams[id]
	if st == nil || len(st.queue) == 0 {
		return nil
	}
	if max <= 0 || max > len(st.queue) {
		max = len(st.queue)
	}
	out := append([]queuedSET(nil), st.queue[:max]...)
	st.queue = append([]queuedSET(nil), st.queue[max:]...)
	return out
}

func (s *memoryStore) peekQueue(id string, max int) []queuedSET {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.streams[id]
	if st == nil || len(st.queue) == 0 {
		return nil
	}
	if max <= 0 || max > len(st.queue) {
		max = len(st.queue)
	}
	return append([]queuedSET(nil), st.queue[:max]...)
}

func (s *memoryStore) ack(id string, jtis []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.streams[id]
	if st == nil || len(jtis) == 0 {
		return
	}
	drop := map[string]struct{}{}
	for _, jti := range jtis {
		drop[jti] = struct{}{}
	}
	kept := st.queue[:0]
	for _, item := range st.queue {
		if _, ok := drop[item.JTI]; !ok {
			kept = append(kept, item)
		}
	}
	st.queue = kept
}

func (s *memoryStore) requeueFront(id string, items []queuedSET) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.streams[id]
	if st == nil || len(items) == 0 {
		return
	}
	st.queue = append(items, st.queue...)
}

func (s *memoryStore) holdQueue(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.streams[id]
	if st == nil {
		return
	}
	st.held = append(st.held, st.queue...)
	st.queue = nil
}

func (s *memoryStore) dropQueues(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.streams[id]
	if st == nil {
		return
	}
	st.queue = nil
	st.held = nil
}

func (s *memoryStore) releaseHeld(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.streams[id]
	if st == nil {
		return
	}
	st.queue = append(st.held, st.queue...)
	st.held = nil
}

func (s *memoryStore) saveSubscription(sub *subscription) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.subscriptions[sub.ID] = sub
}

func (s *memoryStore) getSubscription(id string) *subscription {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.subscriptions[id]
}

func (s *memoryStore) listSubscriptions() []*subscription {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*subscription, 0, len(s.subscriptions))
	for _, sub := range s.subscriptions {
		out = append(out, sub)
	}
	return out
}

func (s *memoryStore) deleteSubscription(id string) *subscription {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub := s.subscriptions[id]
	delete(s.subscriptions, id)
	return sub
}

func (s *memoryStore) subscriptionForStream(streamID, issuer string) *subscription {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sub := range s.subscriptions {
		if sub.StreamID == streamID && (issuer == "" || sub.Issuer == issuer) {
			return sub
		}
	}
	return nil
}

func (s *memoryStore) subscriptionsForPush() []*subscription {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*subscription, 0)
	for _, sub := range s.subscriptions {
		if sub.Delivery == DeliveryMethodPush {
			out = append(out, sub)
		}
	}
	return out
}

func cloneStream(st *stream) *stream {
	if st == nil {
		return nil
	}
	cp := *st
	cp.EventsSupported = append([]string(nil), st.EventsSupported...)
	cp.EventsRequested = append([]string(nil), st.EventsRequested...)
	cp.EventsDelivered = append([]string(nil), st.EventsDelivered...)
	if st.Delivery != nil {
		cp.Delivery = map[string]interface{}{}
		for k, v := range st.Delivery {
			cp.Delivery[k] = v
		}
	}
	cp.subjects = append([]map[string]interface{}(nil), st.subjects...)
	cp.queue = append([]queuedSET(nil), st.queue...)
	cp.held = append([]queuedSET(nil), st.held...)
	return &cp
}

func publicStream(st *stream) map[string]interface{} {
	out := map[string]interface{}{
		"stream_id":                 st.StreamID,
		"iss":                       st.Iss,
		"aud":                       st.Aud,
		"events_supported":          st.EventsSupported,
		"events_requested":          st.EventsRequested,
		"events_delivered":          st.EventsDelivered,
		"delivery":                  st.Delivery,
		"min_verification_interval": st.MinVerificationInterval,
	}
	if st.Description != "" {
		out["description"] = st.Description
	}
	return out
}

func statusDocument(st *stream) map[string]interface{} {
	doc := map[string]interface{}{
		"stream_id": st.StreamID,
		"status":    st.status,
	}
	if st.status == "" {
		doc["status"] = StatusEnabled
	}
	if st.reason != "" {
		doc["reason"] = st.reason
	}
	return doc
}

func nowUnix() int64 {
	return time.Now().Unix()
}
