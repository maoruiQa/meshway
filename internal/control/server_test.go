package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestAuthRequiresTemporaryPasswordChangeAndAdminToggle(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.BootstrapAdmin(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHTTPServer(store, nil).Handler())
	defer server.Close()
	client := server.Client()

	requestJSON(t, client, server.URL, "/api/v1/auth/register", "", map[string]any{"name": "alice", "password": "correct-horse-2027"}, http.StatusForbidden, nil)
	login := requestJSON(t, client, server.URL, "/api/v1/auth/login", "", map[string]any{"name": "admin", "password": "admin"}, http.StatusOK, nil)
	var auth struct {
		Token string `json:"access_token"`
		User  User   `json:"user"`
	}
	if err := json.Unmarshal(login, &auth); err != nil {
		t.Fatal(err)
	}
	if !auth.User.MustChange {
		t.Fatal("initial admin login did not require password change")
	}
	requestJSON(t, client, server.URL, "/api/v1/admin/registration", auth.Token, map[string]bool{"open": true}, http.StatusForbidden, nil)
	requestJSON(t, client, server.URL, "/api/v1/auth/change-password", auth.Token, map[string]string{"current": "admin", "new": "correct-horse-2027"}, http.StatusOK, nil)
	requestJSON(t, client, server.URL, "/api/v1/admin/registration", auth.Token, map[string]bool{"open": true}, http.StatusUnauthorized, nil)

	login = requestJSON(t, client, server.URL, "/api/v1/auth/login", "", map[string]any{"name": "admin", "password": "correct-horse-2027"}, http.StatusOK, nil)
	if err := json.Unmarshal(login, &auth); err != nil {
		t.Fatal(err)
	}
	requestJSON(t, client, server.URL, "/api/v1/admin/registration", auth.Token, map[string]bool{"open": true}, http.StatusOK, nil)
	requestJSON(t, client, server.URL, "/api/v1/auth/register", "", map[string]any{"name": "alice", "password": "correct-horse-2027"}, http.StatusCreated, nil)
}

func requestJSON(t *testing.T, client *http.Client, baseURL, path, token string, body any, want int, result *[]byte) []byte {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != want {
		t.Fatalf("POST %s: got %d, want %d", path, response.StatusCode, want)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(response.Body)
	if result != nil {
		*result = append((*result)[:0], buf.Bytes()...)
	}
	return buf.Bytes()
}
