# OpenID Shared Signals Framework (SSF 1.0)

This authorization server is both an SSF **transmitter** and an SSF **receiver**.

The transmitter advertises CAEP session events. The receiver consumes events from other transmitters (for example a SCIM server) and revokes local sessions.

## Transmitter

Discovery:

```http
GET /.well-known/ssf-configuration
```

Management endpoints require `Authorization: Bearer` with either `API_KEY` or an active access token issued by this server. Tokens in the query string are rejected.

| Endpoint | Methods | Purpose |
|----------|---------|---------|
| `/ssf/streams` | GET, POST, PATCH, PUT, DELETE | Stream configuration |
| `/ssf/status` | GET, POST | Stream status |
| `/ssf/verify` | POST | Request a verification event |
| `/ssf/subjects:add` | POST | Add a subject |
| `/ssf/subjects:remove` | POST | Remove a subject |
| `/ssf/poll` | POST | Poll delivery (RFC 8936) |

Push delivery uses RFC 8935 (`application/secevent+jwt`). SETs are signed with the server RSA key (`PS256`) and published at `/.well-known/jwks.json`.

Successful `POST /revoke` emits `session-revoked` for the token subject.

## Receiver

Push ingest:

```http
POST /ssf/events
Content-Type: application/secevent+jwt
```

Valid SETs return `202 Accepted`. Invalid SETs return `400` with `err` and `description` (RFC 8935).

Operator API (API key via `X-API-Key` or Bearer):

```http
POST /ssf/receiver/connect
GET  /ssf/receiver/subscriptions
GET  /ssf/receiver/subscriptions/{id}
PATCH /ssf/receiver/subscriptions/{id}
PUT  /ssf/receiver/subscriptions/{id}
POST /ssf/receiver/subscriptions/{id}/verify
POST /ssf/receiver/subscriptions/{id}/status
POST /ssf/receiver/subscriptions/{id}/subjects/add
POST /ssf/receiver/subscriptions/{id}/subjects/remove
DELETE /ssf/receiver/subscriptions/{id}
```

Connect body:

```json
{
  "issuer": "https://scim.example",
  "audience": "https://auth.example",
  "access_token": "transmitter-token",
  "delivery": "push",
  "subjects": [{"format": "email", "email": "user@example.com"}]
}
```

On `session-revoked`, `credential-change`, or `risk-level-change`, matching local access/refresh tokens and browser login sessions are revoked, then this server emits `session-revoked` to its own receivers.

## Configuration

```yaml
ssf:
  enabled: true
  push_require_tls: false
  receivers:
    - issuer: https://scim.example
      audience: https://auth.example
      access_token: replace-me
      delivery: push
```

Environment:

| Variable | Default | Meaning |
|----------|---------|---------|
| `SSF_ENABLED` | true | Enable transmitter and receiver |
| `SSF_PUSH_REQUIRE_TLS` | false | Reject `http://` push endpoints |

## Tests

```bash
make test-script SCRIPT=test_ssf_transmitter.sh
make test-script SCRIPT=test_ssf_receiver.sh
```
