package handlers

import (
	"net/http"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
	"github.com/sirupsen/logrus"
)

// RevokeHandler manages OAuth2 token revocation requests
type RevokeHandler struct {
	OAuth2Provider fosite.OAuth2Provider
	Log            *logrus.Logger
	OnRevoked      func(subject string)
}

// NewRevokeHandler creates a new revoke handler
func NewRevokeHandler(oauth2Provider fosite.OAuth2Provider, log *logrus.Logger) *RevokeHandler {
	return &RevokeHandler{
		OAuth2Provider: oauth2Provider,
		Log:            log,
	}
}

// ServeHTTP handles token revocation requests (RFC 7009)
func (h *RevokeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_ = r.ParseForm()
	token := r.Form.Get("token")
	subject := ""
	if token != "" {
		if _, requester, err := h.OAuth2Provider.IntrospectToken(ctx, token, fosite.AccessToken, &openid.DefaultSession{}); err == nil && requester != nil && requester.GetSession() != nil {
			subject = requester.GetSession().GetSubject()
		} else if _, requester, err := h.OAuth2Provider.IntrospectToken(ctx, token, fosite.RefreshToken, &openid.DefaultSession{}); err == nil && requester != nil && requester.GetSession() != nil {
			subject = requester.GetSession().GetSubject()
		}
	}
	err := h.OAuth2Provider.NewRevocationRequest(ctx, r)
	if err != nil {
		h.Log.Errorf("❌ Error revoking token: %v", err)
		h.OAuth2Provider.WriteRevocationResponse(ctx, w, err)
		return
	}
	if h.OnRevoked != nil && subject != "" {
		h.OnRevoked(subject)
	}
	h.OAuth2Provider.WriteRevocationResponse(ctx, w, nil)
}
