package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type contextKey uint8

const userKey contextKey = 1

type RouteSelector func(client Node, exit Node) error

type HTTPServer struct {
	store       *Store
	selectRoute RouteSelector
	exitPort    int
}

func NewHTTPServer(store *Store, selectRoute RouteSelector) *HTTPServer {
	return NewHTTPServerWithExitPort(store, selectRoute, 51901)
}

func NewHTTPServerWithExitPort(store *Store, selectRoute RouteSelector, exitPort int) *HTTPServer {
	if exitPort < 1 || exitPort > 65535 {
		panic("exit UDP port must be between 1 and 65535")
	}
	return &HTTPServer{store: store, selectRoute: selectRoute, exitPort: exitPort}
}

func (s *HTTPServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "product": "Meshway"})
	})
	mux.HandleFunc("GET /api/v1/config", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]int{"exit_udp_port": s.exitPort, "relay_port": s.exitPort})
	})
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST /api/v1/auth/register", s.register)
	mux.HandleFunc("GET /api/v1/registration", s.publicRegistration)
	mux.HandleFunc("POST /api/v1/auth/change-password", s.auth(s.changePassword))
	mux.HandleFunc("POST /api/v1/auth/logout", s.auth(s.logout))
	mux.HandleFunc("GET /api/v1/me", s.auth(s.me))
	mux.HandleFunc("GET /api/v1/settings", s.auth(s.settings))
	mux.HandleFunc("POST /api/v1/admin/registration", s.auth(s.registration))
	mux.HandleFunc("POST /api/v1/client", s.auth(s.client))
	mux.HandleFunc("POST /api/v1/disconnect", s.auth(s.disconnect))
	mux.HandleFunc("GET /api/v1/admin", s.auth(s.admin))
	mux.HandleFunc("POST /api/v1/admin", s.auth(s.admin))
	mux.HandleFunc("POST /api/v1/exit-script", s.auth(s.exitScript))
	mux.HandleFunc("POST /api/v1/nodes/enroll", s.enroll)
	mux.HandleFunc("POST /api/v1/nodes/heartbeat", s.heartbeat)
	mux.HandleFunc("GET /api/v1/exit/peers", s.exitPeers)
	mux.HandleFunc("GET /api/v1/nodes", s.auth(s.nodes))
	mux.HandleFunc("POST /api/v1/nodes/{id}/approve", s.auth(s.approve))
	mux.HandleFunc("POST /api/v1/nodes/{id}/revoke", s.auth(s.revoke))
	mux.HandleFunc("GET /api/v1/exits", s.auth(s.exits))
	mux.HandleFunc("POST /api/v1/connect", s.auth(s.connect))
	return mux
}

func (s *HTTPServer) exitScript(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ServerURL string `json:"server_url"`
		Platform  string `json:"platform"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	serverURL, err := url.Parse(strings.TrimRight(input.ServerURL, "/"))
	if err != nil || serverURL.Scheme != "https" || serverURL.Host == "" || serverURL.Path != "" || serverURL.User != nil || serverURL.RawQuery != "" || serverURL.Fragment != "" {
		writeError(w, http.StatusBadRequest, "server_url must be an HTTPS origin")
		return
	}
	user := currentUser(r)
	key, _, err := s.store.IssueEnrollmentKey(user.ID, "exit")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not issue exit enrollment key")
		return
	}
	server := strings.TrimRight(input.ServerURL, "/")
	contentType, filename, script := "application/x-sh; charset=utf-8", "meshway-exit-linux.sh", generatedExitScript(server, key)
	if input.Platform == "windows" {
		contentType, filename, script = "text/plain; charset=utf-8", "meshway-exit-windows.ps1", generatedWindowsExitScript(server, key)
	} else if input.Platform != "linux" && input.Platform != "" {
		writeError(w, http.StatusBadRequest, "platform must be linux or windows")
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, script)
}

func generatedWindowsExitScript(serverURL, key string) string {
	return fmt.Sprintf(`#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$server = %s
$enrollmentToken = %s
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'))
    exit
}
$installDir = Join-Path $env:LOCALAPPDATA 'Meshway'
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
$binary = Join-Path $installDir 'meshway.exe'
$wintun = Join-Path $installDir 'wintun.dll'
Invoke-WebRequest -UseBasicParsing -Uri ($server + '/downloads/meshway-windows-amd64.exe') -OutFile $binary
Invoke-WebRequest -UseBasicParsing -Uri ($server + '/downloads/wintun.dll') -OutFile $wintun
Invoke-WebRequest -UseBasicParsing -Uri ($server + '/downloads/Wintun-LICENSE.txt') -OutFile (Join-Path $installDir 'Wintun-LICENSE.txt')
$env:PATH = $installDir + ';' + $env:PATH
$env:MESHWAY_ENROLLMENT_TOKEN = $enrollmentToken
try {
    & $binary enroll --server $server --role exit --name $env:COMPUTERNAME
    if ($LASTEXITCODE -ne 0) { throw 'Meshway exit enrollment failed.' }
} finally {
    Remove-Item Env:MESHWAY_ENROLLMENT_TOKEN -ErrorAction SilentlyContinue
}
Write-Host 'Exit node registered. An administrator must approve it if approval is enabled.'
Write-Warning 'Windows NetNat provides IPv4 egress; IPv6 Internet egress through this Windows exit is not guaranteed.'
Write-Host 'Sharing is active in this window. Press Ctrl+C to stop; no startup service is installed.'
& $binary exit run
if ($LASTEXITCODE -ne 0) { throw 'Meshway exit stopped with an error.' }
`, powershellQuote(serverURL), powershellQuote(key))
}

func powershellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func generatedExitScript(serverURL, key string) string {
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
umask 077

server=%s
enrollment_token=%s
name="$(hostname)"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

echo "Share Internet access from this device via $server? Only continue on a device you administer."
read -r -p "Type YES to share: " consent
[[ $consent == YES ]] || exit 1
for command in curl sudo ip nft; do
    command -v "$command" >/dev/null || { echo "Missing required command: $command" >&2; exit 1; }
done
if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
    echo 'This generated script currently supports Linux x86_64 only.' >&2
    exit 1
fi
curl --fail --silent --show-error "$server/downloads/meshway-linux-amd64" -o "$tmp"
sudo install -m 0755 "$tmp" /usr/local/bin/meshway
rm -f "$tmp"
trap - EXIT

MESHWAY_ENROLLMENT_TOKEN="$enrollment_token" /usr/local/bin/meshway enroll --server "$server" --role exit --name "$name"
unset enrollment_token
echo 'Exit node registered. An administrator must approve it before client use.'
echo 'Starting the exit node now. Press Ctrl+C to stop; no startup service is installed.'
sudo --preserve-env=HOME /usr/local/bin/meshway exit run
`, shellQuote(serverURL), shellQuote(key))
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func (s *HTTPServer) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if token == "" || token == r.Header.Get("Authorization") {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		user, err := s.store.UserForToken(token)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "session expired or invalid")
			return
		}
		// A temporary-password session may only inspect its own profile, sign
		// out, or change the password. /me is needed so the web portal can
		// decide to show the password form instead of discarding the session.
		if user.MustChange && r.URL.Path != "/api/v1/me" && r.URL.Path != "/api/v1/auth/change-password" && r.URL.Path != "/api/v1/auth/logout" {
			writeError(w, http.StatusForbidden, "change the temporary password before continuing")
			return
		}
		s.store.mu.Lock()
		session, ok := s.store.state.Sessions[tokenHash(token)]
		s.store.mu.Unlock()
		if !ok {
			writeError(w, 401, "session revoked")
			return
		}
		if session.Device != 0 {
			switch r.URL.Path {
			case "/api/v1/me", "/api/v1/auth/logout", "/api/v1/auth/change-password", "/api/v1/exits", "/api/v1/connect", "/api/v1/disconnect":
			default:
				writeError(w, 403, "use the account portal")
				return
			}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), userKey, user)))
	}
}

func currentUser(r *http.Request) User { user, _ := r.Context().Value(userKey).(User); return user }

func (s *HTTPServer) login(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	user, token, expires, err := s.store.Authenticate(input.Name, input.Password)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": user, "access_token": token, "expires_at": expires})
}

func (s *HTTPServer) register(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name     string `json:"name"`
		Invite   string `json:"invite"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	user, err := s.store.createUser(input.Name, input.Password, false, true, input.Invite)
	if err != nil {
		status := http.StatusBadRequest
		if err.Error() == "registration is closed" {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, user)
}

func (s *HTTPServer) publicRegistration(w http.ResponseWriter, r *http.Request) {
	open, err := s.store.RegistrationOpen()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "registration status unavailable")
		return
	}
	s.store.mu.Lock()
	mode := s.store.state.Mode
	s.store.mu.Unlock()
	writeJSON(w, 200, map[string]any{"open": open, "mode": mode})
}

func (s *HTTPServer) changePassword(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	user := currentUser(r)
	if err := s.store.ChangePassword(user.ID, input.Current, input.New); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "password changed", "message": "Sign in again with the new password."})
}

func (s *HTTPServer) logout(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if err := s.store.Logout(token); err != nil {
		writeError(w, http.StatusInternalServerError, "could not end session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "signed out"})
}

func (s *HTTPServer) me(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, currentUser(r))
}

func (s *HTTPServer) settings(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if !user.Admin {
		writeError(w, http.StatusForbidden, "administrator access required")
		return
	}
	open, err := s.store.RegistrationOpen()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "settings unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"registration_open": open, "require_exit_approval": s.store.ExitApprovalRequired()})
}

func (s *HTTPServer) registration(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if !user.Admin {
		writeError(w, http.StatusForbidden, "administrator access required")
		return
	}
	var input struct {
		Open bool `json:"open"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if err := s.store.SetRegistration(input.Open); err != nil {
		writeError(w, http.StatusInternalServerError, "could not update registration")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"open": input.Open})
}

func (s *HTTPServer) enroll(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Token     string `json:"token"`
		Name      string `json:"name"`
		PublicKey string `json:"public_key"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	s.store.mu.Lock()
	role := s.store.state.Keys[tokenHash(input.Token)].Role
	s.store.mu.Unlock()
	if role != "exit" {
		writeError(w, 401, "exit authorization required")
		return
	}
	node, deviceToken, err := s.store.Enroll(input.Token, input.Name, input.PublicKey, "")
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"node": node, "device_token": deviceToken})
}

func (s *HTTPServer) heartbeat(w http.ResponseWriter, r *http.Request) {
	var input struct {
		NodeID int64 `json:"node_id"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if token == "" || token == r.Header.Get("Authorization") {
		writeError(w, http.StatusUnauthorized, "device token required")
		return
	}
	if err := s.store.Heartbeat(input.NodeID, token); err != nil {
		writeError(w, http.StatusUnauthorized, "unknown device token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "online"})
}

func (s *HTTPServer) exitPeers(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if token == "" || token == r.Header.Get("Authorization") {
		writeError(w, http.StatusUnauthorized, "device token required")
		return
	}
	id, err := strconv.ParseInt(r.URL.Query().Get("node_id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	peers, err := s.store.ExitPeers(id, token)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unknown exit node token")
		return
	}
	writeJSON(w, http.StatusOK, peers)
}

func (s *HTTPServer) nodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.Nodes(currentUser(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "device list unavailable")
		return
	}
	writeJSON(w, http.StatusOK, nodes)
}

func (s *HTTPServer) approve(w http.ResponseWriter, r *http.Request) {
	if !currentUser(r).Admin {
		writeError(w, http.StatusForbidden, "administrator access required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	if err := s.store.ApproveExit(id); err != nil {
		writeError(w, http.StatusNotFound, "exit node not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "approved"})
}

func (s *HTTPServer) revoke(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	if err := s.store.RevokeNode(currentUser(r), id); err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *HTTPServer) exits(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.Nodes(currentUser(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "exit list unavailable")
		return
	}
	exits := []Node{}
	for _, node := range nodes {
		if node.Role == "exit" && node.Approved && node.Online {
			exits = append(exits, node)
		}
	}
	writeJSON(w, http.StatusOK, exits)
}

func (s *HTTPServer) connect(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ClientID int64 `json:"client_id"`
		ExitID   int64 `json:"exit_id"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	ticket, err := s.store.selectRelay(currentUser(r), bearer(r), input.ClientID, input.ExitID, s.exitPort)
	if err != nil {
		writeError(w, 409, err.Error())
		return
	}
	client, err := s.findNode(input.ClientID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "client route unavailable")
		return
	}
	exit, err := s.findNode(input.ExitID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "exit configuration unavailable")
		return
	}
	status := "selected"
	if s.selectRoute != nil && s.selectRoute(client, exit) != nil {
		writeError(w, http.StatusServiceUnavailable, "exit route could not be applied")
		return
	} else if s.selectRoute != nil {
		status = "connected"
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status, "exit": exit, "client_address": client.Address, "client_address6": client.Address6, "relay": ticket, "mode": "global"})
}

func (s *HTTPServer) findNode(id int64) (Node, error) {
	return s.store.FindNode(id)
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "request must contain one JSON object")
		return false
	}
	return true
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		fmt.Fprint(io.Discard, err)
	}
}

func errorStatus(err error) int {
	if errors.Is(err, context.Canceled) {
		return http.StatusRequestTimeout
	}
	return http.StatusInternalServerError
}
