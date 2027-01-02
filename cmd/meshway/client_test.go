package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnrollClientRecoversFromRevokedCachedDevice(t *testing.T) {
	var requests []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/client" || r.Header.Get("Authorization") != "Bearer account-session" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		requests = append(requests, body)
		w.Header().Set("Content-Type", "application/json")
		if _, ok := body["node_id"]; ok {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"device revoked; sign in again"}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"node":         map[string]any{"id": 11, "role": "client", "public_key": body["public_key"]},
			"access_token": "device-session",
			"device_token": "new-device-token",
		})
	}))
	defer server.Close()

	cfg := profile{
		Server:      server.URL,
		UserName:    "alice",
		AccessToken: "account-session",
		NodeID:      7,
		PrivateKey:  "old-private",
		PublicKey:   "old-public",
		DeviceToken: "revoked-device-token",
	}
	if _, err := enrollClient(server.URL, "account-session", "laptop", &cfg); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 2 {
		t.Fatalf("requests = %d, want 2", len(requests))
	}
	if requests[0]["node_id"] != float64(7) || requests[0]["device_token"] != "revoked-device-token" || requests[0]["public_key"] != "old-public" {
		t.Fatalf("first request did not try the cached device: %#v", requests[0])
	}
	if _, ok := requests[1]["node_id"]; ok {
		t.Fatalf("retry must not reuse the revoked node: %#v", requests[1])
	}
	if _, ok := requests[1]["device_token"]; ok {
		t.Fatalf("retry must not send the revoked device token: %#v", requests[1])
	}
	newPublic, _ := requests[1]["public_key"].(string)
	if newPublic == "" || newPublic == "old-public" || newPublic != cfg.PublicKey {
		t.Fatalf("retry did not register a fresh key: %q vs %q", newPublic, cfg.PublicKey)
	}
	if cfg.PrivateKey == "old-private" || cfg.PrivateKey == "" {
		t.Fatal("cached private key was not replaced")
	}
	if cfg.NodeID != 11 || cfg.Role != "client" || cfg.DeviceToken != "new-device-token" || cfg.AccessToken != "device-session" {
		t.Fatalf("profile not updated from retry: %+v", cfg)
	}
}

func TestEnrollClientDoesNotReplaceDeviceOnServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"temporarily unavailable"}`))
	}))
	defer server.Close()

	before := profile{NodeID: 5, PrivateKey: "private", PublicKey: "public", DeviceToken: "device-token", AccessToken: "account"}
	cfg := before
	_, err := enrollClient(server.URL, "account", "laptop", &cfg)
	if err == nil || !strings.Contains(err.Error(), "temporarily unavailable") {
		t.Fatalf("error = %v", err)
	}
	if cfg != before {
		t.Fatalf("cached identity was changed on a non-revocation error: %+v", cfg)
	}
}

func TestSecureURL(t *testing.T) {
	valid := map[string]string{
		"vpn.example:9443":          "https://vpn.example:9443",
		"https://vpn.example/":      "https://vpn.example",
		"http://127.0.0.1:19444":    "http://127.0.0.1:19444",
		"http://localhost:19444/":   "http://localhost:19444",
		"https://vpn.example/path/": "https://vpn.example/path",
	}
	for input, want := range valid {
		got, err := secureURL(input)
		if err != nil || got != want {
			t.Errorf("secureURL(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"http://vpn.example", "ftp://vpn.example", "https://"} {
		if _, err := secureURL(input); err == nil {
			t.Errorf("secureURL(%q) unexpectedly succeeded", input)
		}
	}
}

func TestProfileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.json")
	want := profile{Server: "https://vpn.example", UserName: "alice", AccessToken: "secret", NodeID: 3, Role: "client"}
	if err := writeProfile(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := readProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("profile = %+v, want %+v", got, want)
	}
}
