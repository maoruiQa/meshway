package control

import (
	"bytes"
	"encoding/json"
	"meshway/internal/transport"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"
)

type loginPayload struct {
	User        User   `json:"user"`
	AccessToken string `json:"access_token"`
}

type clientEnrollPayload struct {
	Node        Node   `json:"node"`
	AccessToken string `json:"access_token"`
	DeviceToken string `json:"device_token"`
}

func callJSON(t *testing.T, client *http.Client, method, baseURL, path, token string, body any, want int) []byte {
	t.Helper()
	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, baseURL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(response.Body)
	if response.StatusCode != want {
		t.Fatalf("%s %s: got %d, want %d: %s", method, path, response.StatusCode, want, buf.String())
	}
	return buf.Bytes()
}

func mustLogin(t *testing.T, client *http.Client, baseURL, name, password string) loginPayload {
	t.Helper()
	var out loginPayload
	if err := json.Unmarshal(callJSON(t, client, http.MethodPost, baseURL, "/api/v1/auth/login", "", map[string]string{"name": name, "password": password}, http.StatusOK), &out); err != nil {
		t.Fatal(err)
	}
	if out.AccessToken == "" {
		t.Fatal("login returned an empty token")
	}
	return out
}

func adminFixture(t *testing.T, port int) (*Store, *httptest.Server, *http.Client, string) {
	t.Helper()
	store := testStore(t)
	if created, err := store.BootstrapAdmin(); err != nil || !created {
		t.Fatalf("bootstrap admin: created=%v err=%v", created, err)
	}
	server := httptest.NewServer(NewHTTPServerWithExitPort(store, nil, port).Handler())
	t.Cleanup(server.Close)
	client := server.Client()
	first := mustLogin(t, client, server.URL, "admin", "admin")
	if !first.User.MustChange {
		t.Fatal("bootstrap admin was not required to change the password")
	}
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/change-password", first.AccessToken, map[string]string{"current": "admin", "new": "correct-horse-2027"}, http.StatusOK)
	return store, server, client, mustLogin(t, client, server.URL, "admin", "correct-horse-2027").AccessToken
}

func enrollClientHTTP(t *testing.T, client *http.Client, baseURL, accountToken, name string) clientEnrollPayload {
	t.Helper()
	_, public, err := transport.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var out clientEnrollPayload
	if err := json.Unmarshal(callJSON(t, client, http.MethodPost, baseURL, "/api/v1/client", accountToken, map[string]any{"name": name, "public_key": public}, http.StatusCreated), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

var scriptTokenPattern = regexp.MustCompile(`enrollment_token='([^']+)'`)

func enrollExitHTTP(t *testing.T, client *http.Client, baseURL, accountToken, name string) (Node, string) {
	t.Helper()
	script := string(callJSON(t, client, http.MethodPost, baseURL, "/api/v1/exit-script", accountToken, map[string]string{"server_url": "https://vpn.example"}, http.StatusOK))
	match := scriptTokenPattern.FindStringSubmatch(script)
	if len(match) != 2 {
		t.Fatal("exit script did not contain an enrollment token")
	}
	_, public, err := transport.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Node        Node   `json:"node"`
		DeviceToken string `json:"device_token"`
	}
	data := callJSON(t, client, http.MethodPost, baseURL, "/api/v1/nodes/enroll", "", map[string]string{"token": match[1], "name": name, "public_key": public}, http.StatusCreated)
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out.Node, out.DeviceToken
}

func TestRegistrationModesInvitesExpiryAndRevocation(t *testing.T) {
	store, server, client, adminToken := adminFixture(t, 52017)

	var status struct {
		Open bool   `json:"open"`
		Mode string `json:"mode"`
	}
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/registration", "", nil, http.StatusOK), &status)
	if status.Open || status.Mode != "closed" {
		t.Fatalf("initial registration = %+v, want closed", status)
	}
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/register", "", map[string]string{"name": "alice", "password": "correct-horse-2027"}, http.StatusForbidden)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/admin", "", map[string]string{"action": "mode", "mode": "invite"}, http.StatusUnauthorized)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/admin", adminToken, map[string]string{"action": "mode", "mode": "invite"}, http.StatusOK)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/admin", adminToken, map[string]any{"action": "invite", "max": 1, "expires_at": time.Now().Add(-time.Minute).Unix()}, http.StatusBadRequest)

	var created struct {
		Invite string `json:"invite"`
	}
	_ = json.Unmarshal(callJSON(t, client, http.MethodPost, server.URL, "/api/v1/admin", adminToken, map[string]any{"action": "invite", "max": 1}, http.StatusOK), &created)
	if created.Invite == "" {
		t.Fatal("invitation token was not returned")
	}
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/register", "", map[string]string{"name": "alice", "password": "correct-horse-2027", "invite": created.Invite}, http.StatusCreated)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/register", "", map[string]string{"name": "bobby", "password": "correct-horse-2027", "invite": created.Invite}, http.StatusBadRequest)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/register", "", map[string]string{"name": "alice", "password": "correct-horse-2027", "invite": created.Invite}, http.StatusBadRequest)

	var adminView struct {
		Mode    string            `json:"mode"`
		Users   []User            `json:"users"`
		Invites []Invite          `json:"invites"`
		Groups  map[string]Limits `json:"groups"`
	}
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/admin", adminToken, nil, http.StatusOK), &adminView)
	if adminView.Mode != "invite" || len(adminView.Invites) != 1 || adminView.Invites[0].Used != 1 || len(adminView.Users) != 2 {
		t.Fatalf("admin view after invite registration = %+v", adminView)
	}
	firstInviteID := adminView.Invites[0].ID

	var second struct {
		Invite string `json:"invite"`
	}
	_ = json.Unmarshal(callJSON(t, client, http.MethodPost, server.URL, "/api/v1/admin", adminToken, map[string]any{"action": "invite", "max": 0}, http.StatusOK), &second)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/admin", adminToken, map[string]string{"action": "revoke-invite", "id": "missing"}, http.StatusBadRequest)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/admin", adminToken, map[string]string{"action": "revoke-invite", "id": firstInviteID}, http.StatusOK)
	// Reusing the revoked invitation token fails even though the second invite is valid.
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/register", "", map[string]string{"name": "carol", "password": "correct-horse-2027", "invite": created.Invite}, http.StatusBadRequest)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/register", "", map[string]string{"name": "bobby", "password": "correct-horse-2027", "invite": second.Invite}, http.StatusCreated)

	var third struct {
		Invite string `json:"invite"`
	}
	_ = json.Unmarshal(callJSON(t, client, http.MethodPost, server.URL, "/api/v1/admin", adminToken, map[string]any{"action": "invite", "max": 1}, http.StatusOK), &third)
	store.mu.Lock()
	key := tokenHash(third.Invite)
	invite := store.state.Invites[key]
	invite.Expires = time.Now().Add(-time.Second).Unix()
	store.state.Invites[key] = invite
	store.mu.Unlock()
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/register", "", map[string]string{"name": "carol", "password": "correct-horse-2027", "invite": third.Invite}, http.StatusBadRequest)

	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/admin", adminToken, map[string]string{"action": "mode", "mode": "public"}, http.StatusOK)
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/registration", "", nil, http.StatusOK), &status)
	if !status.Open || status.Mode != "public" {
		t.Fatalf("public registration status = %+v", status)
	}
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/register", "", map[string]string{"name": "dave", "password": "correct-horse-2027"}, http.StatusCreated)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/register", "", map[string]string{"name": "dave", "password": "correct-horse-2027"}, http.StatusBadRequest)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/register", "", map[string]string{"name": "erin", "password": "short"}, http.StatusBadRequest)
	bobby := mustLogin(t, client, server.URL, "bobby", "correct-horse-2027")
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/admin", bobby.AccessToken, map[string]string{"action": "mode", "mode": "closed"}, http.StatusForbidden)
}

func TestTemporaryPasswordRestrictionsLogoutAndChange(t *testing.T) {
	store, server, client, _ := adminFixture(t, 52017)
	_ = store
	// Reset the admin temporarily through the offline path to obtain a fresh must-change session.
	if err := store.ResetAdminPassword("admin", "temporary-password-2027"); err != nil {
		t.Fatal(err)
	}
	temporary := mustLogin(t, client, server.URL, "admin", "temporary-password-2027")
	if !temporary.User.MustChange {
		t.Fatal("reset administrator was not required to change the password")
	}
	callJSON(t, client, http.MethodGet, server.URL, "/api/v1/me", temporary.AccessToken, nil, http.StatusOK)
	callJSON(t, client, http.MethodGet, server.URL, "/api/v1/nodes", temporary.AccessToken, nil, http.StatusForbidden)
	callJSON(t, client, http.MethodGet, server.URL, "/api/v1/admin", temporary.AccessToken, nil, http.StatusForbidden)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/logout", temporary.AccessToken, struct{}{}, http.StatusOK)
	callJSON(t, client, http.MethodGet, server.URL, "/api/v1/me", temporary.AccessToken, nil, http.StatusUnauthorized)

	temporary = mustLogin(t, client, server.URL, "admin", "temporary-password-2027")
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/change-password", temporary.AccessToken, map[string]string{"current": "wrong-password", "new": "next-correct-horse-2027"}, http.StatusBadRequest)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/change-password", temporary.AccessToken, map[string]string{"current": "temporary-password-2027", "new": "short"}, http.StatusBadRequest)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/change-password", temporary.AccessToken, map[string]string{"current": "temporary-password-2027", "new": "next-correct-horse-2027"}, http.StatusOK)
	callJSON(t, client, http.MethodGet, server.URL, "/api/v1/me", temporary.AccessToken, nil, http.StatusUnauthorized)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/login", "", map[string]string{"name": "admin", "password": "temporary-password-2027"}, http.StatusUnauthorized)
	fresh := mustLogin(t, client, server.URL, "admin", "next-correct-horse-2027")
	if fresh.User.MustChange {
		t.Fatal("completed password change still demanded another change")
	}
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/auth/logout", fresh.AccessToken, struct{}{}, http.StatusOK)
	callJSON(t, client, http.MethodGet, server.URL, "/api/v1/me", fresh.AccessToken, nil, http.StatusUnauthorized)
}

func TestClientEnrollmentReuseConflictAndRevocation(t *testing.T) {
	store, server, client, adminToken := adminFixture(t, 52017)
	var config struct {
		ExitUDPPort int `json:"exit_udp_port"`
		RelayPort   int `json:"relay_port"`
	}
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/config", "", nil, http.StatusOK), &config)
	if config.ExitUDPPort != 52017 || config.RelayPort != 52017 {
		t.Fatalf("server config = %+v", config)
	}
	if _, err := store.CreateUser("alice", "correct-horse-2027", false); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bobby", "correct-horse-2027", false); err != nil {
		t.Fatal(err)
	}
	account := mustLogin(t, client, server.URL, "alice", "correct-horse-2027")
	first := enrollClientHTTP(t, client, server.URL, account.AccessToken, "laptop")
	if first.Node.ID == 0 || first.Node.Role != "client" || first.Node.Address == "" || first.Node.Address6 == "" || first.DeviceToken == "" || first.AccessToken == "" {
		t.Fatalf("first client enrollment = %+v", first)
	}
	callJSON(t, client, http.MethodGet, server.URL, "/api/v1/exits", first.AccessToken, nil, http.StatusOK)
	// The account session was exchanged for the device session.
	callJSON(t, client, http.MethodGet, server.URL, "/api/v1/nodes", first.AccessToken, nil, http.StatusForbidden)

	account = mustLogin(t, client, server.URL, "alice", "correct-horse-2027")
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/client", account.AccessToken, map[string]any{
		"name": "ignored", "public_key": first.Node.PublicKey, "node_id": first.Node.ID, "device_token": "wrong-device-token",
	}, http.StatusConflict)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/client", account.AccessToken, map[string]any{
		"name": "ignored", "public_key": "not-the-key", "node_id": first.Node.ID, "device_token": first.DeviceToken,
	}, http.StatusConflict)
	bobby := mustLogin(t, client, server.URL, "bobby", "correct-horse-2027")
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/client", bobby.AccessToken, map[string]any{
		"name": "stolen", "public_key": first.Node.PublicKey, "node_id": first.Node.ID, "device_token": first.DeviceToken,
	}, http.StatusConflict)

	var reused clientEnrollPayload
	_ = json.Unmarshal(callJSON(t, client, http.MethodPost, server.URL, "/api/v1/client", account.AccessToken, map[string]any{
		"name": "ignored", "public_key": first.Node.PublicKey, "node_id": first.Node.ID, "device_token": first.DeviceToken,
	}, http.StatusCreated), &reused)
	if reused.Node.ID != first.Node.ID || reused.DeviceToken != first.DeviceToken || reused.AccessToken == first.AccessToken {
		t.Fatalf("device reuse did not keep identity or rotate session: first=%+v reused=%+v", first, reused)
	}
	callJSON(t, client, http.MethodGet, server.URL, "/api/v1/exits", first.AccessToken, nil, http.StatusUnauthorized)
	callJSON(t, client, http.MethodGet, server.URL, "/api/v1/exits", reused.AccessToken, nil, http.StatusOK)

	account = mustLogin(t, client, server.URL, "alice", "correct-horse-2027")
	// Non-admins cannot revoke somebody else's node, and non-exits are not approved as exits.
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/nodes/"+itoa(first.Node.ID)+"/revoke", bobby.AccessToken, struct{}{}, http.StatusNotFound)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/nodes/"+itoa(first.Node.ID)+"/approve", adminToken, struct{}{}, http.StatusNotFound)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/nodes/"+itoa(first.Node.ID)+"/revoke", account.AccessToken, struct{}{}, http.StatusOK)
	callJSON(t, client, http.MethodGet, server.URL, "/api/v1/exits", reused.AccessToken, nil, http.StatusUnauthorized)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/client", account.AccessToken, map[string]any{
		"name": "ignored", "public_key": first.Node.PublicKey, "node_id": first.Node.ID, "device_token": first.DeviceToken,
	}, http.StatusConflict)

	fresh := enrollClientHTTP(t, client, server.URL, account.AccessToken, "laptop")
	if fresh.Node.ID == first.Node.ID || fresh.DeviceToken == first.DeviceToken {
		t.Fatalf("revoked node identity was reused: first=%+v fresh=%+v", first, fresh)
	}
	var nodes []Node
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/nodes", adminToken, nil, http.StatusOK), &nodes)
	clientCount := 0
	for _, node := range nodes {
		if node.Role == "client" {
			clientCount++
		}
	}
	if clientCount != 1 {
		t.Fatalf("server still lists %d clients after revocation, want 1", clientCount)
	}
}

func TestExitApprovalOnlineSelectionConnectAndRevocation(t *testing.T) {
	store, server, client, adminToken := adminFixture(t, 52017)
	_ = store
	if _, err := store.CreateUser("alice", "correct-horse-2027", false); err != nil {
		t.Fatal(err)
	}
	account := mustLogin(t, client, server.URL, "alice", "correct-horse-2027")
	enrolled := enrollClientHTTP(t, client, server.URL, account.AccessToken, "alice-laptop")
	exit, exitDevice := enrollExitHTTP(t, client, server.URL, adminToken, "gateway")

	if exit.ID == 0 || exit.Role != "exit" || exit.Approved || exit.Endpoint != "" || exit.PublicKey == "" {
		t.Fatalf("new exit = %+v", exit)
	}
	// Unapproved exit is invisible to clients and cannot be approved by a normal user.
	var exits []Node
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/exits", enrolled.AccessToken, nil, http.StatusOK), &exits)
	if len(exits) != 0 {
		t.Fatalf("unapproved exit visible: %+v", exits)
	}
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/nodes/"+itoa(exit.ID)+"/approve", enrolled.AccessToken, struct{}{}, http.StatusForbidden)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/nodes/"+itoa(exit.ID)+"/approve", adminToken, struct{}{}, http.StatusOK)
	// Approved but offline exit is still invisible and cannot be selected.
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/exits", enrolled.AccessToken, nil, http.StatusOK), &exits)
	if len(exits) != 0 {
		t.Fatalf("offline exit visible: %+v", exits)
	}
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/connect", enrolled.AccessToken, map[string]int64{"client_id": enrolled.Node.ID, "exit_id": exit.ID}, http.StatusConflict)

	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/nodes/heartbeat", "", map[string]int64{"node_id": exit.ID}, http.StatusUnauthorized)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/nodes/heartbeat", "invalid-device-token", map[string]int64{"node_id": exit.ID}, http.StatusUnauthorized)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/nodes/heartbeat", exitDevice, map[string]int64{"node_id": exit.ID}, http.StatusOK)
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/exits", enrolled.AccessToken, nil, http.StatusOK), &exits)
	if len(exits) != 1 || exits[0].ID != exit.ID || !exits[0].Online || !exits[0].Approved {
		t.Fatalf("online approved exits = %+v", exits)
	}
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/admin", adminToken, map[string]any{"action": "note", "node": exit.ID, "note": "Frankfurt"}, http.StatusOK)
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/exits", enrolled.AccessToken, nil, http.StatusOK), &exits)
	if exits[0].Note != "Frankfurt" {
		t.Fatalf("exit note was not applied: %+v", exits[0])
	}

	// An account session is not the VPN device session.
	account = mustLogin(t, client, server.URL, "alice", "correct-horse-2027")
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/connect", account.AccessToken, map[string]int64{"client_id": enrolled.Node.ID, "exit_id": exit.ID}, http.StatusConflict)
	var connected struct {
		Status         string      `json:"status"`
		Exit           Node        `json:"exit"`
		ClientAddress  string      `json:"client_address"`
		ClientAddress6 string      `json:"client_address6"`
		Relay          relayTicket `json:"relay"`
		Mode           string      `json:"mode"`
	}
	_ = json.Unmarshal(callJSON(t, client, http.MethodPost, server.URL, "/api/v1/connect", enrolled.AccessToken, map[string]int64{"client_id": enrolled.Node.ID, "exit_id": exit.ID}, http.StatusOK), &connected)
	if connected.Status != "selected" || connected.Exit.ID != exit.ID || connected.Relay.Port != 52017 || len(connected.Relay.Key) != 32 || connected.ClientAddress == "" || connected.ClientAddress6 == "" || connected.Mode != "global" {
		t.Fatalf("connect response = %+v", connected)
	}
	var peers []Node
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/exit/peers?node_id="+itoa(exit.ID), exitDevice, nil, http.StatusOK), &peers)
	if len(peers) != 1 || peers[0].ID != enrolled.Node.ID || peers[0].Relay == nil || peers[0].Relay.Port != 52017 {
		t.Fatalf("exit peers = %+v", peers)
	}
	var view struct {
		Sessions map[int64]lease `json:"sessions"`
	}
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/admin", adminToken, nil, http.StatusOK), &view)
	if _, ok := view.Sessions[enrolled.Node.ID]; !ok {
		t.Fatalf("live session missing from admin view: %+v", view.Sessions)
	}
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/disconnect", enrolled.AccessToken, struct{}{}, http.StatusOK)
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/exit/peers?node_id="+itoa(exit.ID), exitDevice, nil, http.StatusOK), &peers)
	if len(peers) != 0 {
		t.Fatalf("exit still sees disconnected client: %+v", peers)
	}

	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/nodes/"+itoa(exit.ID)+"/revoke", adminToken, struct{}{}, http.StatusOK)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/nodes/heartbeat", exitDevice, map[string]int64{"node_id": exit.ID}, http.StatusUnauthorized)
	callJSON(t, client, http.MethodGet, server.URL, "/api/v1/exit/peers?node_id="+itoa(exit.ID), exitDevice, nil, http.StatusUnauthorized)
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/exits", enrolled.AccessToken, nil, http.StatusOK), &exits)
	if len(exits) != 0 {
		t.Fatalf("revoked exit still visible: %+v", exits)
	}
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/connect", enrolled.AccessToken, map[string]int64{"client_id": enrolled.Node.ID, "exit_id": exit.ID}, http.StatusConflict)
}

// relayTicket mirrors the public JSON shape of relay.Ticket without importing an unexported alias.
type relayTicket struct {
	Key  []byte `json:"key"`
	Port int    `json:"port"`
}

func TestConcurrencyLimitAndExpiredExit(t *testing.T) {
	store, server, client, adminToken := adminFixture(t, 52017)
	if _, err := store.CreateUser("alice", "correct-horse-2027", false); err != nil {
		t.Fatal(err)
	}
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/admin", adminToken, map[string]any{"action": "group", "group": "single", "limits": Limits{Online: 1}}, http.StatusOK)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/admin", adminToken, map[string]any{"action": "assign", "name": "alice", "group": "single", "limits": nil}, http.StatusOK)
	exit, exitDevice := enrollExitHTTP(t, client, server.URL, adminToken, "gateway")
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/nodes/"+itoa(exit.ID)+"/approve", adminToken, struct{}{}, http.StatusOK)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/nodes/heartbeat", exitDevice, map[string]int64{"node_id": exit.ID}, http.StatusOK)

	firstAccount := mustLogin(t, client, server.URL, "alice", "correct-horse-2027")
	first := enrollClientHTTP(t, client, server.URL, firstAccount.AccessToken, "laptop")
	secondAccount := mustLogin(t, client, server.URL, "alice", "correct-horse-2027")
	second := enrollClientHTTP(t, client, server.URL, secondAccount.AccessToken, "phone")
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/connect", first.AccessToken, map[string]int64{"client_id": first.Node.ID, "exit_id": exit.ID}, http.StatusOK)
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/connect", second.AccessToken, map[string]int64{"client_id": second.Node.ID, "exit_id": exit.ID}, http.StatusConflict)

	// Make the exit offline; existing sessions remain but no new connection is accepted.
	store.mu.Lock()
	node := store.state.Nodes[exit.ID]
	node.LastSeen = time.Now().Add(-time.Minute)
	store.state.Nodes[exit.ID] = node
	store.mu.Unlock()
	thirdAccount := mustLogin(t, client, server.URL, "alice", "correct-horse-2027")
	// Reset the live session for a fresh device to isolate the offline check from the concurrency limit.
	store.mu.Lock()
	delete(store.live, first.Node.ID)
	delete(store.state.Routes, first.Node.ID)
	store.mu.Unlock()
	third := enrollClientHTTP(t, client, server.URL, thirdAccount.AccessToken, "tablet")
	callJSON(t, client, http.MethodPost, server.URL, "/api/v1/connect", third.AccessToken, map[string]int64{"client_id": third.Node.ID, "exit_id": exit.ID}, http.StatusConflict)
	var exits []Node
	_ = json.Unmarshal(callJSON(t, client, http.MethodGet, server.URL, "/api/v1/exits", third.AccessToken, nil, http.StatusOK), &exits)
	if len(exits) != 0 {
		t.Fatalf("expired exit remained listed: %+v", exits)
	}
}

func itoa(v int64) string {
	data, _ := json.Marshal(v)
	return string(data)
}
