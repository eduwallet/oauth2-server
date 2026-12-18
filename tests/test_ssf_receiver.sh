#!/bin/bash
# OpenID SSF 1.0 receiver: push rejection, subscribe to this AS as transmitter, verify, disconnect.

set -euo pipefail

BASE_URL="${OAUTH2_SERVER_URL:-http://localhost:8080}"
API_KEY="${API_KEY:-super-secure-random-api-key-change-in-production-32-chars-minimum}"
AUTH_HEADER="Authorization: Bearer ${API_KEY}"

echo "🧪 OpenID SSF Receiver Test"
echo "==========================="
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
        fail "jq is required for SSF receiver tests"
    fi
}

echo ""
echo "📋 Step 1: Receiver admin authentication"
ADMIN_CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/ssf/receiver/subscriptions")
[ "$ADMIN_CODE" = "401" ] || fail "receiver admin without auth should be 401, got $ADMIN_CODE"
echo "✅ Receiver management requires authentication"

echo ""
echo "📋 Step 2: Reject invalid push SET"
INVALID_HEADERS=$(mktemp)
INVALID_BODY=$(mktemp)
trap 'rm -f "$INVALID_HEADERS" "$INVALID_BODY"' EXIT
INVALID_CODE=$(curl -s -D "$INVALID_HEADERS" -o "$INVALID_BODY" -w "%{http_code}" -X POST "$BASE_URL/ssf/events" \
    -H "Content-Type: application/secevent+jwt" \
    --data-binary "not-a-jwt")
[ "$INVALID_CODE" = "400" ] || fail "invalid SET should be 400, got $INVALID_CODE $(cat "$INVALID_BODY")"
tr -d '\r' < "$INVALID_HEADERS" | grep -qi '^Content-Type: application/json' || fail "invalid SET Content-Type must be application/json"
tr -d '\r' < "$INVALID_HEADERS" | grep -qi '^Content-Language: en' || fail "invalid SET Content-Language must be en"
ERR=$(json_get "$(cat "$INVALID_BODY")" '.err // empty')
DESC=$(json_get "$(cat "$INVALID_BODY")" '.description // empty')
[ -n "$ERR" ] && [ -n "$DESC" ] || fail "invalid SET body must include err and description: $(cat "$INVALID_BODY")"
echo "✅ Invalid push SET rejected with RFC 8935 error ($ERR)"

echo ""
echo "📋 Step 3: Subscribe to this server as transmitter (push)"
META=$(curl -s "$BASE_URL/.well-known/ssf-configuration")
ISSUER=$(json_get "$META" '.issuer // empty')
[ -n "$ISSUER" ] && [ "$ISSUER" != "null" ] || fail "transmitter issuer missing: $META"

CONNECT=$(curl -s -w "\n%{http_code}" -X POST "$BASE_URL/ssf/receiver/connect" \
    -H "$AUTH_HEADER" -H "Content-Type: application/json" \
    -d "{\"issuer\":\"${ISSUER}\",\"audience\":\"${ISSUER}\",\"access_token\":\"${API_KEY}\",\"delivery\":\"push\",\"description\":\"ssf-receiver-push\"}")
CONNECT_CODE=$(echo "$CONNECT" | tail -n1)
CONNECT_BODY=$(echo "$CONNECT" | sed '$d')
[ "$CONNECT_CODE" = "201" ] || fail "receiver connect should be 201, got $CONNECT_CODE $CONNECT_BODY"
SUB_ID=$(json_get "$CONNECT_BODY" '.id // empty')
STREAM_ID=$(json_get "$CONNECT_BODY" '.stream_id // empty')
[ -n "$SUB_ID" ] && [ -n "$STREAM_ID" ] || fail "connect response missing ids: $CONNECT_BODY"

VERIFIED=false
for _ in $(seq 1 40); do
    SUB=$(curl -s -H "$AUTH_HEADER" "$BASE_URL/ssf/receiver/subscriptions/${SUB_ID}")
    if [ "$(json_get "$SUB" '.verified')" = "true" ]; then
        VERIFIED=true
        break
    fi
    sleep 0.25
done
[ "$VERIFIED" = "true" ] || fail "push subscription was not verified: $(curl -s -H "$AUTH_HEADER" "$BASE_URL/ssf/receiver/subscriptions/${SUB_ID}")"
echo "✅ Push subscription created and verification SET accepted ($SUB_ID)"

echo ""
echo "📋 Step 4: Read, update, and delete the remote stream"
READ=$(curl -s -H "$AUTH_HEADER" "$BASE_URL/ssf/receiver/subscriptions/${SUB_ID}")
[ "$(json_get "$READ" '.stream_id')" = "$STREAM_ID" ] || fail "receiver stream read failed: $READ"

PATCH=$(curl -s -X PATCH "$BASE_URL/ssf/receiver/subscriptions/${SUB_ID}" \
    -H "$AUTH_HEADER" -H "Content-Type: application/json" \
    -d '{"description":"ssf-receiver-updated"}')
[ "$(json_get "$PATCH" '.stream.description // empty')" = "ssf-receiver-updated" ] || fail "receiver stream update failed: $PATCH"

DELETE_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X DELETE -H "$AUTH_HEADER" "$BASE_URL/ssf/receiver/subscriptions/${SUB_ID}")
[ "$DELETE_CODE" = "204" ] || fail "receiver delete should be 204, got $DELETE_CODE"
GONE=$(curl -s -o /dev/null -w "%{http_code}" -H "$AUTH_HEADER" "$BASE_URL/ssf/receiver/subscriptions/${SUB_ID}")
[ "$GONE" = "404" ] || fail "deleted subscription should be 404, got $GONE"
echo "✅ Receiver stream read/update/delete succeeded"

echo ""
echo "📋 Step 5: Subscribe with poll delivery"
POLL_CONNECT=$(curl -s -w "\n%{http_code}" -X POST "$BASE_URL/ssf/receiver/connect" \
    -H "$AUTH_HEADER" -H "Content-Type: application/json" \
    -d "{\"issuer\":\"${ISSUER}\",\"audience\":\"${ISSUER}\",\"access_token\":\"${API_KEY}\",\"delivery\":\"poll\",\"description\":\"ssf-receiver-poll\"}")
POLL_CODE=$(echo "$POLL_CONNECT" | tail -n1)
POLL_BODY=$(echo "$POLL_CONNECT" | sed '$d')
[ "$POLL_CODE" = "201" ] || fail "poll connect should be 201, got $POLL_CODE $POLL_BODY"
POLL_SUB=$(json_get "$POLL_BODY" '.id // empty')

POLL_VERIFIED=false
for _ in $(seq 1 40); do
    SUB=$(curl -s -H "$AUTH_HEADER" "$BASE_URL/ssf/receiver/subscriptions/${POLL_SUB}")
    if [ "$(json_get "$SUB" '.verified')" = "true" ]; then
        POLL_VERIFIED=true
        break
    fi
    sleep 0.25
done
[ "$POLL_VERIFIED" = "true" ] || fail "poll subscription was not verified: $(curl -s -H "$AUTH_HEADER" "$BASE_URL/ssf/receiver/subscriptions/${POLL_SUB}")"

POLL_DELETE=$(curl -s -o /dev/null -w "%{http_code}" -X DELETE -H "$AUTH_HEADER" "$BASE_URL/ssf/receiver/subscriptions/${POLL_SUB}")
[ "$POLL_DELETE" = "204" ] || fail "poll subscription delete should be 204, got $POLL_DELETE"
echo "✅ Poll subscription verified and deleted"

echo ""
echo "✅ OpenID SSF receiver test completed successfully"
