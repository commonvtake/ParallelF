package clients

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTokensAreCachedAndCloudErrorsDecoded(t *testing.T) {
	var issued atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("client_secret") != "s3cret" {
			http.Error(w, "bad", http.StatusUnauthorized)
			return
		}
		issued.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 300})
	}))
	defer idp.Close()
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/cloud/networks":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in["kind"] != "lab" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"title":"The network is not valid.","errors":[{"field":"cidr","message":"overlaps"}]}`))
		case strings.HasPrefix(r.URL.Path, "/api/v1/cloud/workloads/"):
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cloud.Close()

	tokens := &Tokens{URL: idp.URL, ClientID: "parallelf-labd", Secret: "s3cret", HTTP: http.DefaultClient}
	c := Cloud{&Client{Base: cloud.URL, Tokens: tokens, HTTP: &http.Client{Timeout: 5 * time.Second}}}
	_, err := c.CreateLabNetwork(context.Background(), "p", "lab-x", "10.66.0.0/24")
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != 422 || !strings.Contains(he.Error(), "cidr: overlaps") {
		t.Fatalf("%v", err)
	}
	if _, err := c.Workload(context.Background(), "w"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if issued.Load() != 1 {
		t.Fatalf("tokens issued %d, want 1 (cached)", issued.Load())
	}
}

func TestHealthy(t *testing.T) {
	if _, ok := Healthy([]Sensor{{Status: "silent"}, {Status: "reporting", EngineError: "x"}}); ok {
		t.Fatal("no healthy sensor")
	}
	if s, ok := Healthy([]Sensor{{Name: "a", Status: "reporting"}}); !ok || s.Name != "a" {
		t.Fatal("healthy sensor")
	}
}
