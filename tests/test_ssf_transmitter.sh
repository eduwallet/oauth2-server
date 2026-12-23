#!/bin/bash
# OpenID SSF 1.0 transmitter: metadata, stream management, verification, poll, session-revoked.

set -euo pipefail

BASE_URL="${OAUTH2_SERVER_URL:-http://localhost:8080}"
API_KEY="${API_KEY:-super-secure-random-api-key-change-in-production-32-chars-minimum}"
TEST_USERNAME="${TEST_USERNAME:-john.doe}"
TEST_PASSWORD="${TEST_PASSWORD:-password123}"
AUTH_HEADER="Authorization: Bearer ${API_KEY}"

echo "🧪 OpenID SSF Transmitter Test"
echo "=============================="
echo "Server: $BASE_URL"

fail() {
    echo "❌ $1"
    exit 1
}

json_get() {
    local json="$1"
    local expr="$2"
    if command -v jq >/dev/null 2>&1; then
        echo "$json" | jq -r "$expr"
    else
        fail "jq is required for SSF transmitter tests"
    fi
}

echo ""
echo "📋 Step 1: Transmitter metadata"
META=$(curl -s "$BASE_URL/.well-known/ssf-configuration")
ISSUER=$(json_get "$META" '.issuer // empty')
SPEC=$(json_get "$META" '.spec_version // empty')
JWKS=$(json_get "$META" '.jwks_uri // empty')
CONFIG_EP=$(json_get "$META" '.configuration_endpoint // empty')
STATUS_EP=$(json_get "$META" '.status_endpoint // empty')
VERIFY_EP=$(json_get "$META" '.verification_endpoint // empty')
SESSION_REVOKED=$(json_get "$META" '.events_supported | index("https://schemas.openid.net/secevent/caep/event-type/session-revoked")')
PUSH=$(json_get "$META" '.delivery_methods_supported | index("urn:ietf:rfc:8935")')
POLL=$(json_get "$META" '.delivery_methods_supported | index("urn:ietf:rfc:8936")')

[ "$SPEC" = "1_0" ] || fail "spec_version should be 1_0, got: $META"
[ -n "$ISSUER" ] && [ "$ISSUER" != "null" ] || fail "issuer missing: $META"
[ "$CONFIG_EP" = "${ISSUER}/ssf/streams" ] || fail "configuration_endpoint mismatch: $CONFIG_EP"
[ "$STATUS_EP" = "${ISSUER}/ssf/status" ] || fail "status_endpoint mismatch: $STATUS_EP"
[ "$VERIFY_EP" = "${ISSUER}/ssf/verify" ] || fail "verification_endpoint mismatch: $VERIFY_EP"
[ "$JWKS" = "${ISSUER}/.well-known/jwks.json" ] || fail "jwks_uri mismatch: $JWKS"
[ "$SESSION_REVOKED" != "null" ] || fail "session-revoked not advertised: $META"
[ "$PUSH" != "null" ] && [ "$POLL" != "null" ] || fail "push/poll delivery missing: $META"
echo "✅ Metadata advertises SSF 1.0 transmitter ($ISSUER)"

echo ""
echo "📋 Step 2: Stream management authentication"
MISSING_HEADERS=$(mktemp)
MISSING_CODE=$(curl -s -D "$MISSING_HEADERS" -o /tmp/ssf-missing.json -w "%{http_code}" "$BASE_URL/ssf/streams")
[ "$MISSING_CODE" = "401" ] || fail "missing auth should be 401, got $MISSING_CODE"
tr -d '\r' < "$MISSING_HEADERS" | grep -qi '^WWW-Authenticate:[[:space:]]*Bearer$' || fail "missing auth WWW-Authenticate should be Bearer, got: $(tr -d '\r' < "$MISSING_HEADERS")"

INVALID_HEADERS=$(mktemp)
INVALID_CODE=$(curl -s -D "$INVALID_HEADERS" -o /tmp/ssf-invalid.json -w "%{http_code}" -H "Authorization: Bearer wrong-token" "$BASE_URL/ssf/streams")
[ "$INVALID_CODE" = "401" ] || fail "invalid token should be 401, got $INVALID_CODE"
tr -d '\r' < "$INVALID_HEADERS" | grep -qi 'WWW-Authenticate:[[:space:]]*Bearer error="invalid_token"' || fail "invalid token WWW-Authenticate mismatch: $(tr -d '\r' < "$INVALID_HEADERS")"
rm -f "$MISSING_HEADERS" "$INVALID_HEADERS"

QUERY_CODE=$(curl -s -o /tmp/ssf-query.json -w "%{http_code}" "$BASE_URL/ssf/streams?access_token=${API_KEY}")
[ "$QUERY_CODE" = "401" ] || fail "query access_token should be rejected, got $QUERY_CODE"
echo "✅ Unauthenticated, invalid, and query-string tokens are rejected"

echo ""
echo "📋 Step 3: Create, read, update, replace stream"
CREATE=$(curl -s -w "\n%{http_code}" -X POST "$BASE_URL/ssf/streams" \
    -H "$AUTH_HEADER" -H "Content-Type: application/json" \
    -d '{"description":"ssf-transmitter-test"}')
CREATE_CODE=$(echo "$CREATE" | tail -n1)
CREATE_BODY=$(echo "$CREATE" | sed '$d')
[ "$CREATE_CODE" = "201" ] || fail "stream create should be 201, got $CREATE_CODE $CREATE_BODY"
STREAM_ID=$(json_get "$CREATE_BODY" '.stream_id // empty')
DELIVERY=$(json_get "$CREATE_BODY" '.delivery.method // empty')
[ -n "$STREAM_ID" ] || fail "stream_id missing: $CREATE_BODY"
[ "$DELIVERY" = "urn:ietf:rfc:8936" ] || fail "omitted delivery should default to poll, got $DELIVERY"

READ=$(curl -s -H "$AUTH_HEADER" "$BASE_URL/ssf/streams?stream_id=${STREAM_ID}")
[ "$(json_get "$READ" '.stream_id')" = "$STREAM_ID" ] || fail "stream read failed: $READ"

LIST=$(curl -s -H "$AUTH_HEADER" "$BASE_URL/ssf/streams")
echo "$LIST" | jq -e --arg id "$STREAM_ID" 'map(.stream_id) | index($id) != null' >/dev/null || fail "stream list missing $STREAM_ID: $LIST"

PATCH=$(curl -s -X PATCH "$BASE_URL/ssf/streams" \
    -H "$AUTH_HEADER" -H "Content-Type: application/json" \
    -d "{\"stream_id\":\"${STREAM_ID}\",\"description\":\"updated\"}")
[ "$(json_get "$PATCH" '.description')" = "updated" ] || fail "PATCH failed: $PATCH"

PUT=$(curl -s -X PUT "$BASE_URL/ssf/streams" \
    -H "$AUTH_HEADER" -H "Content-Type: application/json" \
    -d "{\"stream_id\":\"${STREAM_ID}\",\"events_requested\":[\"https://schemas.openid.net/secevent/caep/event-type/session-revoked\"],\"delivery\":{\"method\":\"urn:ietf:rfc:8936\"}}")
[ "$(json_get "$PUT" '.events_delivered | index("https://schemas.openid.net/secevent/caep/event-type/session-revoked")')" != "null" ] || fail "PUT failed: $PUT"
echo "✅ Stream create/read/update/replace succeeded ($STREAM_ID)"

echo ""
echo "📋 Step 4: Status, verification, and poll"
STATUS=$(curl -s -H "$AUTH_HEADER" "$BASE_URL/ssf/status?stream_id=${STREAM_ID}")
[ "$(json_get "$STATUS" '.status')" = "enabled" ] || fail "default status should be enabled: $STATUS"

VERIFY_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE_URL/ssf/verify" \
    -H "$AUTH_HEADER" -H "Content-Type: application/json" \
    -d "{\"stream_id\":\"${STREAM_ID}\",\"state\":\"verify-1\"}")
[ "$VERIFY_CODE" = "204" ] || fail "verify should be 204, got $VERIFY_CODE"

POLL_BODY=$(curl -s -X POST "$BASE_URL/ssf/poll?stream_id=${STREAM_ID}" \
    -H "$AUTH_HEADER" -H "Content-Type: application/json" \
    -d '{"maxEvents":10,"returnImmediately":true}')
SET_COUNT=$(json_get "$POLL_BODY" '.sets | length')
[ "$SET_COUNT" -ge 1 ] || fail "poll should return verification SET: $POLL_BODY"
COMPACT=$(json_get "$POLL_BODY" '.sets | to_entries[0].value')
HDR=$(python3 - "$COMPACT" <<'PY'
import base64, json, sys
part = sys.argv[1].split(".")[0]
pad = "=" * (-len(part) % 4)
print(json.dumps(json.loads(base64.urlsafe_b64decode(part + pad))))
PY
)
echo "$HDR" | jq -e '.typ == "secevent+jwt"' >/dev/null || fail "SET typ should be secevent+jwt: $HDR"
echo "✅ Verification event delivered over poll"

echo ""
echo "📋 Step 5: Token revocation emits session-revoked"
TOKEN_RESP=$(curl -s -X POST "$BASE_URL/token" \
    -u "web-app-client:web-app-secret" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -d "grant_type=password&username=${TEST_USERNAME}&password=${TEST_PASSWORD}&scope=openid profile")
ACCESS_TOKEN=$(json_get "$TOKEN_RESP" '.access_token // empty')
[ -n "$ACCESS_TOKEN" ] && [ "$ACCESS_TOKEN" != "null" ] || fail "password grant failed: $TOKEN_RESP"

REVOKE_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE_URL/revoke" \
    -u "web-app-client:web-app-secret" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -d "token=${ACCESS_TOKEN}")
[ "$REVOKE_CODE" = "200" ] || fail "revoke should be 200, got $REVOKE_CODE"

# Drain verification leftovers, then look for session-revoked.
ACK_JTIS=$(json_get "$POLL_BODY" '.sets | keys')
curl -s -X POST "$BASE_URL/ssf/poll?stream_id=${STREAM_ID}" \
    -H "$AUTH_HEADER" -H "Content-Type: application/json" \
    -d "{\"ack\":${ACK_JTIS},\"returnImmediately\":true}" >/dev/null

SESSION_POLL=$(curl -s -X POST "$BASE_URL/ssf/poll?stream_id=${STREAM_ID}" \
    -H "$AUTH_HEADER" -H "Content-Type: application/json" \
    -d '{"maxEvents":10,"returnImmediately":true}')
SESSION_SET=$(json_get "$SESSION_POLL" '.sets | to_entries[0].value // empty')
[ -n "$SESSION_SET" ] || fail "expected session-revoked SET after /revoke: $SESSION_POLL"
SESSION_PAYLOAD=$(python3 - "$SESSION_SET" <<'PY'
import base64, json, sys
part = sys.argv[1].split(".")[1]
pad = "=" * (-len(part) % 4)
print(json.dumps(json.loads(base64.urlsafe_b64decode(part + pad))))
PY
)
echo "$SESSION_PAYLOAD" | jq -e '.events["https://schemas.openid.net/secevent/caep/event-type/session-revoked"] != null' >/dev/null \
    || fail "SET is not session-revoked: $SESSION_PAYLOAD"
echo "✅ Revocation emitted CAEP session-revoked"

echo ""
echo "📋 Step 6: Error handling and delete"
BAD_JSON=$(curl -s -o /tmp/ssf-bad.json -w "%{http_code}" -X POST "$BASE_URL/ssf/streams" \
    -H "$AUTH_HEADER" -H "Content-Type: application/json" \
    -d '{"description":')
[ "$BAD_JSON" = "400" ] || fail "broken JSON should be 400, got $BAD_JSON"

UNKNOWN=$(curl -s -o /dev/null -w "%{http_code}" -H "$AUTH_HEADER" "$BASE_URL/ssf/streams?stream_id=missing-stream")
[ "$UNKNOWN" = "404" ] || fail "unknown stream should be 404, got $UNKNOWN"

DELETE_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X DELETE -H "$AUTH_HEADER" "$BASE_URL/ssf/streams?stream_id=${STREAM_ID}")
[ "$DELETE_CODE" = "204" ] || fail "delete should be 204, got $DELETE_CODE"
GONE=$(curl -s -o /dev/null -w "%{http_code}" -H "$AUTH_HEADER" "$BASE_URL/ssf/streams?stream_id=${STREAM_ID}")
[ "$GONE" = "404" ] || fail "deleted stream should be 404, got $GONE"
echo "✅ Error handling and delete succeeded"

echo ""
echo "✅ OpenID SSF transmitter test completed successfully"
