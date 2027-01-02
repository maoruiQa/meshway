package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"meshway/internal/transport"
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

func TestEnrollWithoutPublicAddress(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.BootstrapAdmin(); err != nil {
		t.Fatal(err)
	}
	if err := store.ChangePassword(1, "admin", "new-password-example"); err != nil {
		t.Fatal(err)
	}
	key, _, err := store.IssueEnrollmentKey(1, "exit")
	if err != nil {
		t.Fatal(err)
	}
	_, publicKey, err := transport.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHTTPServerWithExitPort(store, nil, 52017).Handler())
	defer server.Close()
	body := map[string]string{"token": key, "name": "exit", "public_key": publicKey}
	response := requestJSON(t, server.Client(), server.URL, "/api/v1/nodes/enroll", "", body, http.StatusCreated, nil)
	var result struct {
		Node Node `json:"node"`
	}
	if err := json.Unmarshal(response, &result); err != nil {
		t.Fatal(err)
	}
	if result.Node.Endpoint != "" {
		t.Fatalf("server exposed a direct endpoint: %q", result.Node.Endpoint)
	}
}

func TestExitScriptRequiresAuthAndGeneratesScopedDownload(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.BootstrapAdmin(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHTTPServerWithExitPort(store, nil, 52017).Handler())
	defer server.Close()
	client := server.Client()

	configResponse, err := client.Get(server.URL + "/api/v1/config")
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		ExitUDPPort int `json:"exit_udp_port"`
	}
	if err := json.NewDecoder(configResponse.Body).Decode(&config); err != nil {
		configResponse.Body.Close()
		t.Fatal(err)
	}
	configResponse.Body.Close()
	if configResponse.StatusCode != http.StatusOK || config.ExitUDPPort != 52017 {
		t.Fatalf("unexpected server config: status=%d port=%d", configResponse.StatusCode, config.ExitUDPPort)
	}
	requestJSON(t, client, server.URL, "/api/v1/exit-script", "", map[string]string{"server_url": "https://vpn.example", "endpoint_host": "vpn.example"}, http.StatusUnauthorized, nil)
	login := requestJSON(t, client, server.URL, "/api/v1/auth/login", "", map[string]string{"name": "admin", "password": "admin"}, http.StatusOK, nil)
	var auth struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal(login, &auth); err != nil {
		t.Fatal(err)
	}
	requestJSON(t, client, server.URL, "/api/v1/auth/change-password", auth.Token, map[string]string{"current": "admin", "new": "correct-horse-2027"}, http.StatusOK, nil)
	login = requestJSON(t, client, server.URL, "/api/v1/auth/login", "", map[string]string{"name": "admin", "password": "correct-horse-2027"}, http.StatusOK, nil)
	if err := json.Unmarshal(login, &auth); err != nil {
		t.Fatal(err)
	}
	requestJSON(t, client, server.URL, "/api/v1/exit-script", auth.Token, map[string]string{"server_url": "http://vpn.example", "endpoint_host": "vpn.example"}, http.StatusBadRequest, nil)
	requestJSON(t, client, server.URL, "/api/v1/exit-script", auth.Token, map[string]string{"server_url": "https://vpn.example", "endpoint_host": "invalid host"}, http.StatusBadRequest, nil)

	req, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/exit-script", strings.NewReader("{\"server_url\":\"https://vpn.example\"}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+auth.Token)
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(response.Header.Get("Content-Disposition"), "meshway-exit-linux.sh") || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected script response: status=%d headers=%v", response.StatusCode, response.Header)
	}
	var script bytes.Buffer
	if _, err := script.ReadFrom(response.Body); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"server='https://vpn.example'", "--role exit", "enrollment_token='", "downloads/meshway-linux-amd64", "meshway exit run", "Press Ctrl+C", "administrator must approve"} {
		if !strings.Contains(script.String(), expected) {
			t.Errorf("generated script does not contain %q", expected)
		}
	}
	if bash, err := exec.LookPath("bash"); err == nil {
		command := exec.Command(bash, "-n")
		command.Stdin = bytes.NewReader(script.Bytes())
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("generated script has invalid bash syntax: %v: %s", err, output)
		}
	}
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

func TestAdminInvitesGroupsSessionsAndRevocation(t *testing.T) {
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
	login := requestJSON(t, client, server.URL, "/api/v1/auth/login", "", map[string]any{"name": "admin", "password": "admin"}, 200, nil)
	var auth struct {
		Token string `json:"access_token"`
	}
	if err = json.Unmarshal(login, &auth); err != nil {
		t.Fatal(err)
	}
	requestJSON(t, client, server.URL, "/api/v1/auth/change-password", auth.Token, map[string]string{"current": "admin", "new": "correct-horse-2027"}, 200, nil)
	login = requestJSON(t, client, server.URL, "/api/v1/auth/login", "", map[string]any{"name": "admin", "password": "correct-horse-2027"}, 200, nil)
	_ = json.Unmarshal(login, &auth)
	requestJSON(t, client, server.URL, "/api/v1/admin", auth.Token, map[string]string{"action": "mode", "mode": "invite"}, 200, nil)
	created := requestJSON(t, client, server.URL, "/api/v1/admin", auth.Token, map[string]any{"action": "invite", "max": 1}, 200, nil)
	var invite struct {
		Code string `json:"invite"`
	}
	if err = json.Unmarshal(created, &invite); err != nil || invite.Code == "" {
		t.Fatal("invite not issued", err)
	}
	requestJSON(t, client, server.URL, "/api/v1/auth/register", "", map[string]any{"name": "alice", "password": "correct-horse-2027", "invite": invite.Code}, 201, nil)
	requestJSON(t, client, server.URL, "/api/v1/auth/register", "", map[string]any{"name": "bobby", "password": "correct-horse-2027", "invite": invite.Code}, 400, nil)
	requestJSON(t, client, server.URL, "/api/v1/admin", auth.Token, map[string]any{"action": "group", "group": "basic", "limits": Limits{Online: 1, Up: 256, Down: 512}}, 200, nil)
	requestJSON(t, client, server.URL, "/api/v1/admin", auth.Token, map[string]any{"action": "assign", "name": "alice", "group": "basic", "limits": Limits{Online: 2}}, 200, nil)
	requestJSON(t, client, server.URL, "/api/v1/admin", auth.Token, map[string]string{"action": "reset", "name": "alice", "password": "rotated-password-2027"}, 200, nil)
	requestJSON(t, client, server.URL, "/api/v1/auth/login", "", map[string]any{"name": "alice", "password": "correct-horse-2027"}, 401, nil)
	requestJSON(t, client, server.URL, "/api/v1/auth/login", "", map[string]any{"name": "alice", "password": "rotated-password-2027"}, 200, nil)
	requestJSON(t, client, server.URL, "/api/v1/admin", auth.Token, map[string]string{"action": "delete", "name": "alice"}, 200, nil)
	requestJSON(t, client, server.URL, "/api/v1/auth/login", "", map[string]any{"name": "alice", "password": "rotated-password-2027"}, 401, nil)
}
