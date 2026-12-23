package ssf

const (
	DeliveryMethodPush = "urn:ietf:rfc:8935"
	DeliveryMethodPoll = "urn:ietf:rfc:8936"

	VerificationEvent    = "https://schemas.openid.net/secevent/ssf/event-type/verification"
	StreamUpdatedEvent   = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated"
	CAEPSessionRevoked   = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	CAEPCredentialChange = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
	CAEPDeviceCompliance = "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change"
	CAEPRiskLevelChange  = "https://schemas.openid.net/secevent/caep/event-type/risk-level-change"

	SETTypeHeader = "secevent+jwt"

	StatusEnabled  = "enabled"
	StatusPaused   = "paused"
	StatusDisabled = "disabled"
)

func eventsSupported() []string {
	return []string{
		VerificationEvent,
		StreamUpdatedEvent,
		CAEPSessionRevoked,
		CAEPCredentialChange,
		CAEPDeviceCompliance,
		CAEPRiskLevelChange,
	}
}

func validStatus(status string) bool {
	return status == StatusEnabled || status == StatusPaused || status == StatusDisabled
}
