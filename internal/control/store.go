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
	"net"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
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
	Registration bool                     `json:"registration_open"`
}

type storedUser struct {
	User
	PasswordHash string `json:"password_hash"`
	CreatedAt    int64  `json:"created_at"`
}

type session struct {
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
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Admin      bool   `json:"admin"`
	MustChange bool   `json:"must_change_password"`
}

type Node struct {
	ID        int64     `json:"id"`
	UserID    int64     `json:"user_id"`
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	PublicKey string    `json:"public_key"`
	Endpoint  string    `json:"endpoint"`
	Address   string    `json:"address"`
	Address6  string    `json:"address6"`
	Approved  bool      `json:"approved"`
	Online    bool      `json:"online"`
	LastSeen  time.Time `json:"last_seen"`
}

func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, state: newState()}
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
	return s, nil
}

func newState() persistedState {
	return persistedState{NextUserID: 1, NextNodeID: 1, Users: map[string]storedUser{}, Sessions: map[string]session{}, Keys: map[string]enrollmentKey{}, Nodes: map[int64]Node{}, NodeTokens: map[int64]string{}, Routes: map[int64]int64{}}
}

func (s *persistedState) normalize() {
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
	user := User{ID: s.state.NextUserID, Name: "admin", Admin: true, MustChange: true}
	s.state.NextUserID++
	s.state.Users[user.Name] = storedUser{User: user, PasswordHash: hash, CreatedAt: time.Now().Unix()}
	return true, s.save()
}

func (s *Store) CreateUser(name, password string, admin bool) (User, error) {
	return s.createUser(name, password, admin, false)
}

func (s *Store) RegisterUser(name, password string) (User, error) {
	return s.createUser(name, password, false, true)
}

func (s *Store) createUser(name, password string, admin, public bool) (User, error) {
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
	if public && !s.state.Registration {
		return User{}, errors.New("registration is closed")
	}
	if _, exists := s.state.Users[name]; exists {
		return User{}, errors.New("username already exists")
	}
	user := User{ID: s.state.NextUserID, Name: name, Admin: admin}
	s.state.NextUserID++
	s.state.Users[name] = storedUser{User: user, PasswordHash: hash, CreatedAt: time.Now().Unix()}
	if err := s.save(); err != nil {
		return User{}, err
	}
	return user, nil
}

func (s *Store) Authenticate(name, password string) (User, string, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.state.Users[name]
	if !ok || !checkPassword(user.PasswordHash, password) {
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
	if !ok || session.ExpiresAt <= time.Now().Unix() {
		return User{}, errors.New("session expired")
	}
	for _, user := range s.state.Users {
		if user.ID == session.UserID {
			return user.User, nil
		}
	}
	return User{}, errors.New("unknown user")
}

func (s *Store) Logout(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.state.Sessions, tokenHash(token))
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
	if enrollment.Role == "exit" {
		host, portText, err := net.SplitHostPort(endpoint)
		port, portErr := strconv.Atoi(portText)
		if err != nil || host == "" || portErr != nil || port < 1 || port > 65535 {
			return Node{}, "", errors.New("exit nodes must advertise a reachable UDP endpoint")
		}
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
	now := time.Now()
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
	if !ok || s.state.NodeTokens[nodeID] != tokenHash(token) {
		return errors.New("unknown device token")
	}
	node.LastSeen = time.Now()
	s.state.Nodes[nodeID] = node
	return s.save()
}

func (s *Store) Nodes(user User) ([]Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nodes := []Node{}
	for _, node := range s.state.Nodes {
		if !user.Admin && node.UserID != user.ID && !(node.Role == "exit" && node.Approved) {
			continue
		}
		node.Online = time.Since(node.LastSeen) < 45*time.Second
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
	if !clientOK || !exitOK || client.UserID != user.ID || client.Role != "client" || exit.Role != "exit" || !exit.Approved || time.Since(exit.LastSeen) >= 45*time.Second {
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
	node.Online = time.Since(node.LastSeen) < 45*time.Second
	return node, nil
}

func (s *Store) ExitPeers(exitID int64, token string) ([]Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	exit, ok := s.state.Nodes[exitID]
	if !ok || exit.Role != "exit" || !exit.Approved || s.state.NodeTokens[exitID] != tokenHash(token) {
		return nil, errors.New("unknown exit node token")
	}
	peers := []Node{}
	for clientID, selectedExit := range s.state.Routes {
		if selectedExit != exitID {
			continue
		}
		if client, ok := s.state.Nodes[clientID]; ok && client.Role == "client" && time.Since(client.LastSeen) < 45*time.Second {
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
