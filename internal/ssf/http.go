package ssf

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

func writeJSON(w http.ResponseWriter, status int, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]string{"error": detail})
}

func writeSETError(w http.ResponseWriter, err error) {
	code := "invalid_request"
	desc := "SET rejected"
	if se, ok := err.(*setError); ok {
		code = se.Code
		desc = se.Description
	} else if err != nil {
		desc = err.Error()
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Language", "en")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"err": code, "description": desc})
}

func unauthorized(w http.ResponseWriter, invalidToken bool, detail string) {
	if invalidToken {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	} else {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	writeJSON(w, http.StatusUnauthorized, map[string]string{
		"error":             "unauthorized",
		"error_description": detail,
	})
}

func readBody(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	return io.ReadAll(io.LimitReader(r.Body, 1<<20))
}

func streamIDFrom(r *http.Request, body map[string]interface{}) string {
	if id := r.URL.Query().Get("stream_id"); id != "" {
		return id
	}
	if body != nil {
		if id, ok := body["stream_id"].(string); ok {
			return id
		}
	}
	return ""
}

func bearerToken(r *http.Request) (string, bool, bool) {
	if r.URL.Query().Has("access_token") {
		return "", false, true
	}
	header := r.Header.Get("Authorization")
	if header == "" {
		return "", false, false
	}
	scheme, value, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(value) == "" {
		return "", true, false
	}
	return strings.TrimSpace(value), false, false
}

func asStringSlice(v interface{}) ([]string, error) {
	if v == nil {
		return []string{}, nil
	}
	raw, ok := v.([]interface{})
	if !ok {
		if ss, ok := v.([]string); ok {
			return ss, nil
		}
		return nil, errString("must be an array of strings")
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s, ok := item.(string)
		if !ok || s == "" {
			return nil, errString("must be an array of strings")
		}
		out = append(out, s)
	}
	return out, nil
}

type simpleError string

func (e simpleError) Error() string { return string(e) }

func errString(s string) error { return simpleError(s) }
