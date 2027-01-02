package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), "meshway.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func TestDefaultAdminIsOneTimeAndMustChangePassword(t *testing.T) {
	store := testStore(t)
	created, err := store.BootstrapAdmin()
	if err != nil || !created {
		t.Fatalf("bootstrap admin: created=%v err=%v", created, err)
	}
	user, token, _, err := store.Authenticate("admin", "admin")
	if err != nil || !user.MustChange || !user.Admin || token == "" {
		t.Fatalf("initial admin auth: user=%+v err=%v", user, err)
	}
	if err := store.ChangePassword(user.ID, "admin", "short"); err == nil {
		t.Fatal("temporary admin accepted a weak replacement password")
	}
	if err := store.ChangePassword(user.ID, "admin", "correct-horse-2027"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UserForToken(token); err == nil {
		t.Fatal("password change did not revoke the old session")
	}
	changed, err := store.BootstrapAdmin()
	if err != nil || changed {
		t.Fatalf("bootstrap must not overwrite existing accounts: changed=%v err=%v", changed, err)
	}
}

func TestRegistrationClosedByDefault(t *testing.T) {
	store := testStore(t)
	open, err := store.RegistrationOpen()
	if err != nil || open {
		t.Fatalf("registration should start closed: open=%v err=%v", open, err)
	}
	if err := store.SetRegistration(true); err != nil {
		t.Fatal(err)
	}
	open, err = store.RegistrationOpen()
	if err != nil || !open {
		t.Fatalf("registration toggle failed: open=%v err=%v", open, err)
	}
}

func TestEnrollmentKeySingleUseAndExitApproval(t *testing.T) {
	store := testStore(t)
	if _, err := store.CreateUser("alice", "correct-horse-2027", false); err != nil {
		t.Fatal(err)
	}
	user, _, _, err := store.Authenticate("alice", "correct-horse-2027")
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := store.IssueEnrollmentKey(user.ID, "exit")
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
	exit, _, err := store.Enroll(key, "remote-exit", publicKey, "203.0.113.8:51900")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Enroll(key, "replay", publicKey, "203.0.113.8:51900"); err == nil {
		t.Fatal("enrollment key replay succeeded")
	}
	if err := store.ApproveExit(exit.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.Heartbeat(exit.ID, "wrong-device-token"); err == nil {
		t.Fatal("heartbeat accepted an invalid device token")
	}
}

func TestExpiredEnrollmentKeyRejected(t *testing.T) {
	store := testStore(t)
	user, err := store.CreateUser("alice", "correct-horse-2027", false)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := store.IssueEnrollmentKey(user.ID, "client")
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	item := store.state.Keys[tokenHash(key)]
	item.Expires = time.Now().Add(-time.Minute).Unix()
	store.state.Keys[tokenHash(key)] = item
	store.mu.Unlock()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
	if _, _, err := store.Enroll(key, "expired-device", publicKey, ""); err == nil {
		t.Fatal("expired enrollment key was accepted")
	}
}

func TestSelectedClientIsReturnedOnlyToApprovedExitAgent(t *testing.T) {
	store := testStore(t)
	user, err := store.CreateUser("alice", "correct-horse-2027", false)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, clientToken := testWireGuardKey(t), ""
	exitKey := testWireGuardKey(t)
	clientEnrollment, _, err := store.IssueEnrollmentKey(user.ID, "client")
	if err != nil {
		t.Fatal(err)
	}
	client, clientToken, err := store.Enroll(clientEnrollment, "laptop", clientKey, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(client.Address, "10.239.") || !strings.HasPrefix(client.Address6, "fd42:6d65:7368:1::") {
		t.Fatalf("client address is outside the exit forwarding pools: %s, %s", client.Address, client.Address6)
	}
	exitEnrollment, _, err := store.IssueEnrollmentKey(user.ID, "exit")
	if err != nil {
		t.Fatal(err)
	}
	exit, exitToken, err := store.Enroll(exitEnrollment, "gateway", exitKey, "203.0.113.8:51900")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Heartbeat(client.ID, clientToken); err != nil {
		t.Fatal(err)
	}
	if err := store.Heartbeat(exit.ID, exitToken); err != nil {
		t.Fatal(err)
	}
	if err := store.ApproveExit(exit.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.SelectExit(user, client.ID, exit.ID); err != nil {
		t.Fatal(err)
	}
	peers, err := store.ExitPeers(exit.ID, exitToken)
	if err != nil || len(peers) != 1 || peers[0].ID != client.ID {
		t.Fatalf("exit peers = %+v, err=%v", peers, err)
	}
	if _, err := store.ExitPeers(exit.ID, "invalid"); err == nil {
		t.Fatal("exit peer list accepted an invalid node token")
	}
	store.mu.Lock()
	staleClient := store.state.Nodes[client.ID]
	staleClient.LastSeen = time.Now().Add(-time.Minute)
	store.state.Nodes[client.ID] = staleClient
	store.mu.Unlock()
	peers, err = store.ExitPeers(exit.ID, exitToken)
	if err != nil || len(peers) != 0 {
		t.Fatalf("offline client remained on exit peer list: %+v, err=%v", peers, err)
	}
}

func testWireGuardKey(t *testing.T) string {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key)
}

func TestResetAdminPasswordRequiresExistingAdminAndInvalidatesSessions(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err = store.BootstrapAdmin(); err != nil {
		t.Fatal(err)
	}
	if err = store.ResetAdminPassword("missing", "long-test-password"); err == nil {
		t.Fatal("reset created a missing administrator")
	}
	_, _, _, err = store.Authenticate("admin", "admin")
	if err != nil {
		t.Fatal(err)
	}
	_, token, _, err := store.Authenticate("admin", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err = store.ResetAdminPassword("admin", "temporary-password-2027"); err != nil {
		t.Fatal(err)
	}
	if _, err = store.UserForToken(token); err == nil {
		t.Fatal("reset left an existing session valid")
	}
	account, _, _, err := store.Authenticate("admin", "temporary-password-2027")
	if err != nil || !account.MustChange {
		t.Fatal("reset did not require password change", err)
	}
}
