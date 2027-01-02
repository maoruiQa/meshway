package control

import (
	"crypto/ecdh"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"meshway/internal/relay"
	"net/netip"
	"os"
	"regexp"
	"sort"

	"strings"
	"sync"
	"time"
)

const passwordRounds = 310_000

var usernamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{2,30}[a-z0-9]$`)

type Store struct {
	mu    sync.Mutex
	path  string
	state persistedState
	live  map[int64]*lease
}

type persistedState struct {
	NextUserID   int64                    `json:"next_user_id"`
	NextNodeID   int64                    `json:"next_node_id"`
	Users        map[string]storedUser    `json:"users"`
	Sessions     map[string]session       `json:"sessions"`
	Keys         map[string]enrollmentKey `json:"keys"`
	Nodes        map[int64]Node           `json:"nodes"`
	NodeTokens   map[int64]string         `json:"node_tokens"`
	Routes       map[int64]int64          `json:"routes"`
	Mode         string                   `json:"mode"`
	ExitApproval string                   `json:"exit_approval_mode"`
	Invites      map[string]Invite        `json:"invites"`
	Groups       map[string]Limits        `json:"groups"`
	Registration bool                     `json:"registration_open"`
}

type storedUser struct {
	User
	PasswordHash string `json:"password_hash"`
	CreatedAt    int64  `json:"created_at"`
}

type session struct {
	Device    int64 `json:"device,omitempty"`
	UserID    int64 `json:"user_id"`
	ExpiresAt int64 `json:"expires_at"`
}

type enrollmentKey struct {
	UserID  int64  `json:"user_id"`
	Role    string `json:"role"`
	Expires int64  `json:"expires_at"`
	Used    bool   `json:"used"`
}

type User struct {
	Disabled   bool    `json:"disabled"`
	Group      string  `json:"group"`
	Override   *Limits `json:"override,omitempty"`
	ID         int64   `json:"id"`
	Name       string  `json:"name"`
	Admin      bool    `json:"admin"`
	MustChange bool    `json:"must_change_password"`
}

type Node struct {
	Relay     *relay.Ticket `json:"relay,omitempty"`
	Note      string        `json:"note"`
	Load      int           `json:"load"`
	ID        int64         `json:"id"`
	UserID    int64         `json:"user_id"`
	Name      string        `json:"name"`
	Role      string        `json:"role"`
	PublicKey string        `json:"public_key"`
	Endpoint  string        `json:"-"`
	Address   string        `json:"address"`
	Address6  string        `json:"address6"`
	Approved  bool          `json:"approved"`
	Online    bool          `json:"online"`
	LastSeen  time.Time     `json:"last_seen"`
}

func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, state: newState(), live: map[int64]*lease{}}
	s.state.normalize()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.state); err != nil {
		return nil, fmt.Errorf("decode Meshway state: %w", err)
	}
	s.state.normalize()
	s.state.Routes = map[int64]int64{}
	for id, n := range s.state.Nodes {
		n.LastSeen = time.Time{}
		s.state.Nodes[id] = n
	}
	return s, nil
}

func newState() persistedState {
	return persistedState{NextUserID: 1, NextNodeID: 1, Users: map[string]storedUser{}, Sessions: map[string]session{}, Keys: map[string]enrollmentKey{}, Nodes: map[int64]Node{}, NodeTokens: map[int64]string{}, Routes: map[int64]int64{}}
}

func (s *persistedState) normalize() {
	if s.Groups == nil {
		s.Groups = map[string]Limits{"default": {}}
	}
	if s.Invites == nil {
		s.Invites = map[string]Invite{}
	}
	if s.Mode == "" {
		s.Mode = "closed"
		if s.Registration {
			s.Mode = "public"
		}
	}
	if s.ExitApproval == "" {
		s.ExitApproval = "required"
	}
	for name, u := range s.Users {
		if u.Group == "" {
			u.Group = "default"
			s.Users[name] = u
		}
	}
	if s.NextUserID < 1 {
		s.NextUserID = 1
	}
	if s.NextNodeID < 1 {
		s.NextNodeID = 1
	}
	if s.Users == nil {
		s.Users = map[string]storedUser{}
	}
	if s.Sessions == nil {
		s.Sessions = map[string]session{}
	}
	if s.Keys == nil {
		s.Keys = map[string]enrollmentKey{}
	}
	if s.Nodes == nil {
		s.Nodes = map[int64]Node{}
	}
	if s.NodeTokens == nil {
		s.NodeTokens = map[int64]string{}
	}
	if s.Routes == nil {
		s.Routes = map[int64]int64{}
	}
}

func (s *Store) Close() error { return nil }

func (s *Store) save() error {
	b, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func (s *Store) BootstrapAdmin() (bool, error) {
	return s.BootstrapAdminWithPassword("admin")
}

func (s *Store) BootstrapAdminWithPassword(password string) (bool, error) {
	if len([]rune(password)) == 0 || len([]rune(password)) > 128 {
		return false, errors.New("bootstrap administrator password must be 1-128 characters")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.state.Users) != 0 {
		return false, nil
	}
	hash, err := hashPassword(password)
	if err != nil {
		return false, err
	}
	user := User{Group: "default", ID: s.state.NextUserID, Name: "admin", Admin: true, MustChange: true}
	s.state.NextUserID++
	s.state.Users[user.Name] = storedUser{User: user, PasswordHash: hash, CreatedAt: time.Now().Unix()}
	return true, s.save()
}

// ResetAdminPassword is for an offline local recovery command. It never creates an administrator.
func (s *Store) ResetAdminPassword(name, password string) error {
	if password != "admin" && (len([]rune(password)) < 12 || len([]rune(password)) > 128) {
		return errors.New("temporary password must be admin or 12-128 characters")
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.state.Users[name]
	if !ok || !user.Admin {
		return errors.New("administrator not found")
	}
	s.invalidate(user.ID, false)
	for token, session := range s.state.Sessions {
		if session.UserID == user.ID {
			delete(s.state.Sessions, token)
		}
	}
	user.PasswordHash = hash
	user.MustChange = true
	s.state.Users[name] = user
	return s.save()
}

func (s *Store) CreateUser(name, password string, admin bool) (User, error) {
	return s.createUser(name, password, admin, false)
}

func (s *Store) RegisterUser(name, password string) (User, error) {
	return s.createUser(name, password, false, true)
}

func (s *Store) createUser(name, password string, admin, public bool, invitation ...string) (User, error) {
	if !usernamePattern.MatchString(name) {
		return User{}, errors.New("username must be 4-32 lowercase letters, digits, or hyphens")
	}
	if len([]rune(password)) < 12 || len([]rune(password)) > 128 {
		return User{}, errors.New("password must be 12-128 characters")
	}
	hash, err := hashPassword(password)
	if err != nil {
		return User{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var ik string
	if public && s.state.Mode == "invite" && len(invitation) == 1 {
		ik = tokenHash(invitation[0])
		i, ok := s.state.Invites[ik]
		if !ok || i.Revoked || i.Expires != 0 && i.Expires <= time.Now().Unix() || i.Max > 0 && i.Used >= i.Max {
			return User{}, errors.New("invitation expired or unavailable")
		}
	} else if public && s.state.Mode != "public" {
		return User{}, errors.New("registration is closed")
	}
	if _, exists := s.state.Users[name]; exists {
		return User{}, errors.New("username already exists")
	}
	user := User{Group: "default", ID: s.state.NextUserID, Name: name, Admin: admin}
	s.state.NextUserID++
	s.state.Users[name] = storedUser{User: user, PasswordHash: hash, CreatedAt: time.Now().Unix()}
	if ik != "" {
		i := s.state.Invites[ik]
		i.Used++
		s.state.Invites[ik] = i
	}
	if err := s.save(); err != nil {
		delete(s.state.Users, name)
		s.state.NextUserID--
		if ik != "" {
			i := s.state.Invites[ik]
			i.Used--
			s.state.Invites[ik] = i
		}
		return User{}, err
	}
	return user, nil
}

func (s *Store) Authenticate(name, password string) (User, string, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.state.Users[name]
	if !ok || user.Disabled || !checkPassword(user.PasswordHash, password) {
		return User{}, "", time.Time{}, errors.New("invalid username or password")
	}
	plain, err := randomToken()
	if err != nil {
		return User{}, "", time.Time{}, err
	}
	expires := time.Now().Add(24 * time.Hour)
	s.state.Sessions[tokenHash(plain)] = session{UserID: user.ID, ExpiresAt: expires.Unix()}
	if err := s.save(); err != nil {
		return User{}, "", time.Time{}, err
	}
	return user.User, plain, expires, nil
}

func (s *Store) UserForToken(token string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.state.Sessions[tokenHash(token)]
	if !ok || session.ExpiresAt != 0 && session.ExpiresAt <= time.Now().Unix() {
		return User{}, errors.New("session expired")
	}
	for _, user := range s.state.Users {
		if user.ID == session.UserID && !user.Disabled {
			return user.User, nil
		}
	}
	return User{}, errors.New("unknown user")
}

func (s *Store) Logout(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := tokenHash(token)
	if d := s.state.Sessions[k].Device; d != 0 {
		s.drop(d)
	}
	delete(s.state.Sessions, k)
	return s.save()
}

func (s *Store) ChangePassword(userID int64, current, next string) error {
	if len([]rune(next)) < 12 || len([]rune(next)) > 128 {
		return errors.New("password must be 12-128 characters")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for name, user := range s.state.Users {
		if user.ID != userID {
			continue
		}
		if !checkPassword(user.PasswordHash, current) {
			return errors.New("current password is incorrect")
		}
		hash, err := hashPassword(next)
		if err != nil {
			return err
		}
		user.PasswordHash = hash
		user.MustChange = false
		s.state.Users[name] = user
		found = true
		break
	}
	if !found {
		return errors.New("unknown user")
	}
	s.invalidate(userID, false)
	for key, item := range s.state.Sessions {
		if item.UserID == userID {
			delete(s.state.Sessions, key)
		}
	}
	return s.save()
}

func (s *Store) RegistrationOpen() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Registration, nil
}

func (s *Store) SetRegistration(open bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Registration = open
	s.state.Mode = "closed"
	if open {
		s.state.Mode = "public"
	}
	return s.save()
}

func (s *Store) IssueEnrollmentKey(userID int64, role string) (string, time.Time, error) {
	if role != "client" && role != "exit" {
		return "", time.Time{}, errors.New("role must be client or exit")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !hasUserID(s.state, userID) {
		return "", time.Time{}, errors.New("unknown user")
	}
	plain, err := randomToken()
	if err != nil {
		return "", time.Time{}, err
	}
	expires := time.Now().Add(10 * time.Minute)
	s.state.Keys[tokenHash(plain)] = enrollmentKey{UserID: userID, Role: role, Expires: expires.Unix()}
	return plain, expires, s.save()
}

func (s *Store) Enroll(token, name, publicKey, endpoint string) (Node, string, error) {
	key, keyErr := base64.StdEncoding.DecodeString(publicKey)
	if keyErr != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != publicKey {
		return Node{}, "", errors.New("invalid WireGuard public key")
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Node{}, "", err
	}
	peer, err := ecdh.X25519().NewPublicKey(key)
	if err != nil {
		return Node{}, "", errors.New("invalid WireGuard public key")
	}
	if _, err := private.ECDH(peer); err != nil {
		return Node{}, "", errors.New("invalid WireGuard public key")
	}
	if len(name) < 1 || len(name) > 64 {
		return Node{}, "", errors.New("device name must be 1-64 characters")
	}
	if strings.ContainsAny(endpoint, " \t\r\n") || len(endpoint) > 255 {
		return Node{}, "", errors.New("invalid endpoint")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	keyHash := tokenHash(token)
	enrollment, ok := s.state.Keys[keyHash]
	if !ok || enrollment.Used || enrollment.Expires <= time.Now().Unix() {
		return Node{}, "", errors.New("enrollment key is invalid, expired, or already used")
	}
	endpoint = ""
	if !s.enabled(enrollment.UserID) {
		return Node{}, "", errors.New("account unavailable")
	}
	for _, node := range s.state.Nodes {
		if node.PublicKey == publicKey {
			return Node{}, "", errors.New("public key is already enrolled")
		}
	}
	address, address6, err := allocateAddress(s.state, enrollment.Role)
	if err != nil {
		return Node{}, "", err
	}
	deviceToken, err := randomToken()
	if err != nil {
		return Node{}, "", err
	}
	now := time.Time{}
	node := Node{ID: s.state.NextNodeID, UserID: enrollment.UserID, Name: name, Role: enrollment.Role, PublicKey: publicKey, Endpoint: endpoint, Address: address, Address6: address6, LastSeen: now}
	s.state.NextNodeID++
	s.state.Nodes[node.ID] = node
	s.state.NodeTokens[node.ID] = tokenHash(deviceToken)
	enrollment.Used = true
	s.state.Keys[keyHash] = enrollment
	if err := s.save(); err != nil {
		return Node{}, "", err
	}
	return node, deviceToken, nil
}

func allocateAddress(state persistedState, role string) (string, string, error) {
	used := map[string]bool{}
	used6 := map[string]bool{}
	for _, node := range state.Nodes {
		used[node.Address] = true
		used6[node.Address6] = true
	}
	for count := 0; count < 16000; count++ {
		address := netip.AddrFrom4([4]byte{10, 239, byte(count / 254), byte(count%254 + 1)})
		prefix := "1"
		if role == "exit" {
			address = netip.AddrFrom4([4]byte{100, 127, byte(count / 254), byte(count%254 + 1)})
			prefix = "2"
		}
		address6 := fmt.Sprintf("fd42:6d65:7368:%s::%x", prefix, count+1)
		if !used[address.String()] && !used6[address6] {
			return address.String(), address6, nil
		}
	}
	return "", "", errors.New("address pool exhausted")
}

func (s *Store) Heartbeat(nodeID int64, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	node, ok := s.state.Nodes[nodeID]
	if !ok || !s.enabled(node.UserID) || s.state.NodeTokens[nodeID] != tokenHash(token) {
		return errors.New("unknown device token")
	}
	node.LastSeen = time.Now()
	s.state.Nodes[nodeID] = node
	return nil
}

func (s *Store) Nodes(user User) ([]Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nodes := []Node{}
	for _, node := range s.state.Nodes {
		approved := s.exitApprovedLocked(node)
		if !user.Admin && node.UserID != user.ID && !(node.Role == "exit" && approved) {
			continue
		}
		if node.Role == "exit" {
			node.Approved = approved
		}
		node.Online = s.enabled(node.UserID) && time.Since(node.LastSeen) < 18*time.Second
		for _, l := range s.live {
			if l.Exit == node.ID && l.Stats.Active {
				node.Load++
			}
		}
		nodes = append(nodes, node)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Role != nodes[j].Role {
			return nodes[i].Role < nodes[j].Role
		}
		return nodes[i].Name < nodes[j].Name
	})
	return nodes, nil
}

func (s *Store) exitApprovalRequiredLocked() bool {
	return s.state.ExitApproval != "disabled"
}

func (s *Store) ExitApprovalRequired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exitApprovalRequiredLocked()
}

func (s *Store) exitApprovedLocked(node Node) bool {
	return node.Approved || node.Role == "exit" && !s.exitApprovalRequiredLocked()
}

func (s *Store) ApproveExit(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	node, ok := s.state.Nodes[id]
	if !ok || node.Role != "exit" {
		return errors.New("exit node not found")
	}
	node.Approved = true
	s.state.Nodes[id] = node
	return s.save()
}

func (s *Store) RevokeNode(user User, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	node, ok := s.state.Nodes[id]
	if !ok || (!user.Admin && node.UserID != user.ID) {
		return errors.New("device not found")
	}
	s.drop(id)
	delete(s.state.Nodes, id)
	delete(s.state.NodeTokens, id)
	delete(s.state.Routes, id)
	for clientID, exitID := range s.state.Routes {
		if exitID == id {
			delete(s.state.Routes, clientID)
		}
	}
	return s.save()
}

func (s *Store) SelectExit(user User, clientID, exitID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	client, clientOK := s.state.Nodes[clientID]
	exit, exitOK := s.state.Nodes[exitID]
	if !clientOK || !exitOK || client.UserID != user.ID || client.Role != "client" || exit.Role != "exit" || !s.exitApprovedLocked(exit) || time.Since(exit.LastSeen) >= 45*time.Second {
		return errors.New("device or approved online exit is unavailable")
	}
	s.state.Routes[clientID] = exitID
	return s.save()
}

func (s *Store) FindNode(id int64) (Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	node, ok := s.state.Nodes[id]
	if !ok {
		return Node{}, errors.New("node missing")
	}
	node.Online = s.enabled(node.UserID) && time.Since(node.LastSeen) < 18*time.Second
	for _, l := range s.live {
		if l.Exit == node.ID && l.Stats.Active {
			node.Load++
		}
	}
	return node, nil
}

func (s *Store) ExitPeers(exitID int64, token string) ([]Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	exit, ok := s.state.Nodes[exitID]
	if !ok || exit.Role != "exit" || !s.enabled(exit.UserID) || !s.exitApprovedLocked(exit) || s.state.NodeTokens[exitID] != tokenHash(token) {
		return nil, errors.New("unknown exit node token")
	}
	peers := []Node{}
	for clientID, selectedExit := range s.state.Routes {
		if selectedExit != exitID {
			continue
		}
		if client, ok := s.state.Nodes[clientID]; ok && client.Role == "client" && time.Since(client.LastSeen) < 45*time.Second {
			if l := s.live[clientID]; l != nil {
				t := l.Rule.Exit
				client.Relay = &t
			}
			peers = append(peers, client)
		}
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].ID < peers[j].ID })
	return peers, nil
}

func hasUserID(state persistedState, id int64) bool {
	for _, user := range state.Users {
		if user.ID == id {
			return true
		}
	}
	return false
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordRounds, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", passwordRounds, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func checkPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	var rounds int
	if _, err := fmt.Sscanf(parts[1], "%d", &rounds); err != nil || rounds < 100_000 || rounds > 2_000_000 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(salt) < 16 || len(want) != 32 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, rounds, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
