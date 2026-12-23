package ssf

import (
	"context"
	"net/http"
	"strings"
)

// ReceiverConfig is a transmitter this server should subscribe to at startup.
type ReceiverConfig struct {
	Issuer          string
	Audience        string
	AccessToken     string
	TokenURL        string
	ClientID        string
	ClientSecret    string
	Delivery        string
	Subjects        []map[string]interface{}
	EventsRequested []string
}

// Service implements the OpenID SSF 1.0 transmitter and receiver.
type Service struct {
	FallbackIssuer      string
	APIKey              string
	PushRequireTLS      bool
	GetPrivateKey       func(context.Context) (interface{}, error)
	TokenActive         func(context.Context, string) bool
	RevokeSubject       func(context.Context, string, string) error
	BaseURL             func(*http.Request) string
	HTTPClient          *http.Client
	Log                 interface{ Printf(string, ...interface{}) }
	ConfiguredReceivers []ReceiverConfig
	store               *memoryStore
}

func NewService() *Service {
	return &Service{store: newMemoryStore()}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/.well-known/ssf-configuration":
		s.handleMetadata(w, r)
	case path == "/ssf/streams":
		s.handleStreams(w, r)
	case path == "/ssf/status":
		s.handleStatus(w, r)
	case path == "/ssf/verify":
		s.handleVerify(w, r)
	case path == "/ssf/poll":
		s.handlePoll(w, r)
	case path == "/ssf/subjects:add":
		s.handleSubjects(w, r, true)
	case path == "/ssf/subjects:remove":
		s.handleSubjects(w, r, false)
	case path == "/ssf/events":
		s.handlePushEvents(w, r)
	case path == "/ssf/receiver" || strings.HasPrefix(path, "/ssf/receiver/"):
		s.handleReceiverAdmin(w, r)
	default:
		http.NotFound(w, r)
	}
}
