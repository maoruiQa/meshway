package control

import (
	"context"
	"errors"
	"meshway/internal/relay"
	"net"
	"net/http"
	"net/rpc"
	"strings"
	"time"
)

type Limits struct {
	Online int `json:"online"`
	Up     int `json:"up_kbps"`
	Down   int `json:"down_kbps"`
}

func (l Limits) valid() bool {
	return l.Online >= 0 && l.Online <= 16000 && l.Up >= 0 && l.Down >= 0 && l.Up <= 100000000 && l.Down <= 100000000
}

type Invite struct {
	ID      string `json:"id"`
	Max     int    `json:"max"`
	Used    int    `json:"used"`
	Expires int64  `json:"expires_at"`
	Revoked bool   `json:"revoked"`
}
type lease struct {
	Exit    int64       `json:"exit"`
	Rule    relay.Rule  `json:"-"`
	Stats   relay.Stats `json:"stats"`
	Started time.Time   `json:"started"`
	Seen    time.Time   `json:"-"`
}

func (s *Store) enabled(id int64) bool {
	for _, u := range s.state.Users {
		if u.ID == id {
			return !u.Disabled && !u.MustChange
		}
	}
	return false
}
func (s *Store) drop(id int64) {
	for k, v := range s.state.Sessions {
		if v.Device == id {
			delete(s.state.Sessions, k)
		}
	}
	for c, l := range s.live {
		if c == id || l.Exit == id {
			delete(s.live, c)
			delete(s.state.Routes, c)
		}
	}
}
func (s *Store) invalidate(id int64, remove bool) {
	for k, v := range s.state.Sessions {
		if v.UserID == id {
			delete(s.state.Sessions, k)
		}
	}
	for k, v := range s.state.Keys {
		if v.UserID == id {
			delete(s.state.Keys, k)
		}
	}
	for k, n := range s.state.Nodes {
		if n.UserID == id {
			s.drop(k)
			if remove {
				delete(s.state.Nodes, k)
				delete(s.state.NodeTokens, k)
			}
		}
	}
}
func (s *Store) limits(u User) Limits {
	if u.Override != nil {
		return *u.Override
	}
	return s.state.Groups[u.Group]
}
func (s *Store) selectRelay(user User, auth string, c, x int64, port int) (relay.Ticket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, b := s.state.Nodes[c], s.state.Nodes[x]
	u := s.state.Users[user.Name]
	now := time.Now()
	if s.state.Sessions[tokenHash(auth)].Device != c || a.Role != "client" || a.UserID != user.ID || b.Role != "exit" || !s.exitApprovedLocked(b) || !s.enabled(b.UserID) || now.Sub(b.LastSeen) >= 18*time.Second || a.PublicKey == b.PublicKey {
		return relay.Ticket{}, errors.New("device or approved online exit unavailable")
	}
	count := 0
	for id, l := range s.live {
		if l.Rule.Account == u.ID && id != c {
			count++
		}
	}
	q := s.limits(u.User)
	if q.Online > 0 && count >= q.Online {
		return relay.Ticket{}, errors.New("account connection limit reached")
	}
	if l := s.live[c]; l != nil && l.Stats.Active {
		return relay.Ticket{}, errors.New("disconnect the current tunnel first")
	}
	a.LastSeen = now
	s.state.Nodes[c] = a
	s.state.Routes[c] = x
	r := relay.Rule{Client: relay.NewTicket(port), Exit: relay.NewTicket(port), Account: u.ID, Up: q.Up, Down: q.Down}
	s.live[c] = &lease{Exit: x, Rule: r, Started: now, Seen: now}
	return r.Client, nil
}
func (s *Store) syncHub(sock string) {
	rules := map[int64]relay.Rule{}
	s.mu.Lock()
	now := time.Now()
	for c, l := range s.live {
		if now.Sub(l.Seen) > 22*time.Second || now.Sub(s.state.Nodes[l.Exit].LastSeen) > 18*time.Second {
			delete(s.live, c)
			delete(s.state.Routes, c)
			continue
		}
		for _, u := range s.state.Users {
			if u.ID == l.Rule.Account {
				q := s.limits(u.User)
				l.Rule.Up = q.Up
				l.Rule.Down = q.Down
				break
			}
		}
		rules[c] = l.Rule
	}
	s.mu.Unlock()
	conn, e := net.DialTimeout("unix", sock, time.Second)
	if e != nil {
		return
	}
	conn.SetDeadline(time.Now().Add(time.Second))
	cl := rpc.NewClient(conn)
	defer cl.Close()
	var stats map[int64]relay.Stats
	if cl.Call("Hub.Sync", rules, &stats) != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, st := range stats {
		if l := s.live[c]; l != nil && l.Rule.Client.ID() == rules[c].Client.ID() {
			l.Stats = st
			if st.Active {
				l.Seen = now
				n := s.state.Nodes[c]
				n.LastSeen = now
				s.state.Nodes[c] = n
			}
		}
	}
}
func (s *Store) SyncRelay(ctx context.Context, sock string) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.syncHub(sock)
		}
	}
}
func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}
func (s *HTTPServer) client(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name   string `json:"name"`
		Public string `json:"public_key"`
		Device string `json:"device_token"`
		ID     int64  `json:"node_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	u := currentUser(r)
	db := s.store
	var n Node
	var e error
	dev := in.Device
	if in.ID != 0 {
		n, e = db.FindNode(in.ID)
		if e != nil || n.UserID != u.ID || n.Role != "client" || n.PublicKey != in.Public {
			writeError(w, 409, "device revoked; sign in again")
			return
		}
	} else {
		k, _, err := db.IssueEnrollmentKey(u.ID, "client")
		if err != nil {
			writeError(w, 500, "cannot authorize device")
			return
		}
		n, dev, e = db.Enroll(k, in.Name, in.Public, "")
		if e != nil {
			writeError(w, 400, e.Error())
			return
		}
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	k := tokenHash(bearer(r))
	v, ok := db.state.Sessions[k]
	if !ok || v.Device != 0 {
		writeError(w, 403, "device unavailable")
		return
	}
	if db.state.NodeTokens[n.ID] != tokenHash(dev) {
		// Treat a stale cached device secret like a revoked node so every
		// client can drop its cached identity and enroll a fresh key once.
		writeError(w, 409, "device revoked; sign in again")
		return
	}
	// Exchange the short account session for a revocable, VPN-only device session.
	token, e := randomToken()
	if e != nil {
		writeError(w, 500, "cannot start session")
		return
	}
	delete(db.state.Sessions, k)
	db.drop(n.ID)
	db.state.Sessions[tokenHash(token)] = session{UserID: u.ID, Device: n.ID}
	if db.save() != nil {
		writeError(w, 500, "session not saved")
		return
	}
	writeJSON(w, 201, map[string]any{"node": n, "device_token": dev, "access_token": token})
}
func (s *HTTPServer) disconnect(w http.ResponseWriter, r *http.Request) {
	db := s.store
	db.mu.Lock()
	defer db.mu.Unlock()
	id := db.state.Sessions[tokenHash(bearer(r))].Device
	if id != 0 {
		delete(db.live, id)
		delete(db.state.Routes, id)
		n := db.state.Nodes[id]
		n.LastSeen = time.Time{}
		db.state.Nodes[id] = n
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
func (s *HTTPServer) admin(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	if !actor.Admin {
		writeError(w, 403, "administrator access required")
		return
	}
	db := s.store
	var in struct {
		Action, Name, Mode, Group, ID, Password, Note string
		Node                                          int64
		Max                                           int
		Expires                                       int64 `json:"expires_at"`
		RequireApproval                               bool  `json:"require_approval"`
		Limits                                        *Limits
	}
	if r.Method == "POST" && !readJSON(w, r, &in) {
		return
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	st := &db.state
	if r.Method == "GET" {
		users := []User{}
		for _, u := range st.Users {
			users = append(users, u.User)
		}
		inv := []Invite{}
		for _, i := range st.Invites {
			inv = append(inv, i)
		}
		writeJSON(w, 200, map[string]any{"mode": st.Mode, "users": users, "groups": st.Groups, "invites": inv, "sessions": db.live, "require_exit_approval": st.ExitApproval != "disabled"})
		return
	}
	bad := func() { writeError(w, 400, "invalid administration request") }
	if in.Limits != nil && !in.Limits.valid() {
		bad()
		return
	}
	result := map[string]string{"status": "ok"}
	switch in.Action {
	case "mode":
		if in.Mode != "closed" && in.Mode != "public" && in.Mode != "invite" {
			bad()
			return
		}
		st.Mode = in.Mode
		st.Registration = in.Mode == "public"
	case "exit-approval":
		st.ExitApproval = "disabled"
		if in.RequireApproval {
			st.ExitApproval = "required"
		}
	case "invite":
		if in.Max < 0 || in.Expires != 0 && in.Expires <= time.Now().Unix() {
			bad()
			return
		}
		token, e := randomToken()
		if e != nil {
			bad()
			return
		}
		key := tokenHash(token)
		st.Invites[key] = Invite{ID: key[:16], Max: in.Max, Expires: in.Expires}
		result["invite"] = token
	case "revoke-invite":
		found := false
		for k, i := range st.Invites {
			if i.ID == in.ID {
				i.Revoked = true
				st.Invites[k] = i
				found = true
			}
		}
		if !found {
			bad()
			return
		}
	case "group":
		if strings.TrimSpace(in.Group) == "" || len(in.Group) > 48 || in.Limits == nil {
			bad()
			return
		}
		st.Groups[in.Group] = *in.Limits
	case "note":
		n, ok := st.Nodes[in.Node]
		if !ok || len(in.Note) > 160 {
			bad()
			return
		}
		n.Note = in.Note
		st.Nodes[n.ID] = n
	default:
		u, ok := st.Users[in.Name]
		if !ok || u.Admin && in.Action != "assign" {
			bad()
			return
		}
		switch in.Action {
		case "assign":
			if _, ok := st.Groups[in.Group]; !ok {
				bad()
				return
			}
			u.Group = in.Group
			u.Override = in.Limits
		case "enable":
			u.Disabled = false
		case "disable":
			u.Disabled = true
			db.invalidate(u.ID, true)
		case "delete":
			db.invalidate(u.ID, true)
			delete(st.Users, in.Name)
		case "reset":
			if len([]rune(in.Password)) < 12 || len([]rune(in.Password)) > 128 {
				bad()
				return
			}
			h, e := hashPassword(in.Password)
			if e != nil {
				bad()
				return
			}
			u.PasswordHash = h
			u.MustChange = true
			db.invalidate(u.ID, true)
		default:
			bad()
			return
		}
		if in.Action != "delete" {
			st.Users[u.Name] = u
		}
	}
	if db.save() != nil {
		writeError(w, 500, "could not save account settings")
		return
	}
	writeJSON(w, 200, result)
}
