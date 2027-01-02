package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
	"meshway/internal/control"
	"meshway/internal/exitagent"
	"meshway/internal/relay"
	"meshway/internal/transport"
)

type profile struct {
	Server      string `json:"server"`
	UserName    string `json:"user_name"`
	AccessToken string `json:"access_token"`
	DeviceToken string `json:"device_token"`
	PrivateKey  string `json:"private_key"`
	PublicKey   string `json:"public_key"`
	NodeID      int64  `json:"node_id"`
	NodeName    string `json:"node_name"`
	Role        string `json:"role"`
	Address     string `json:"address"`
	Address6    string `json:"address6"`
	LastExit    int64  `json:"last_exit"`
}

type apiError struct {
	Message string `json:"error"`
	Status  int    `json:"-"`
}

func (e *apiError) Error() string { return e.Message }

type clientSession struct {
	Node        control.Node `json:"node"`
	Token       string       `json:"access_token"`
	DeviceToken string       `json:"device_token"`
}

// enrollClient reuses the saved device identity when possible. If the server
// reports that cached device as revoked, it registers a fresh key instead of
// leaving the account permanently unable to sign in on this machine.
func enrollClient(base, accessToken, name string, cfg *profile) (clientSession, error) {
	var out clientSession
	reused := cfg.NodeID != 0 && cfg.PrivateKey != "" && cfg.PublicKey != "" && cfg.DeviceToken != ""
	if !reused {
		private, public, err := transport.NewKeyPair()
		if err != nil {
			return out, err
		}
		cfg.PrivateKey, cfg.PublicKey = private, public
	}
	request := map[string]any{"name": name, "public_key": cfg.PublicKey}
	if reused {
		request["node_id"] = cfg.NodeID
		request["device_token"] = cfg.DeviceToken
	}
	err := call(base, "POST", "/api/v1/client", accessToken, request, &out)
	var detail *apiError
	if err != nil && reused && errors.As(err, &detail) && detail.Status == http.StatusConflict {
		private, public, keyErr := transport.NewKeyPair()
		if keyErr != nil {
			return out, keyErr
		}
		cfg.NodeID, cfg.DeviceToken = 0, ""
		cfg.PrivateKey, cfg.PublicKey = private, public
		out = clientSession{}
		err = call(base, "POST", "/api/v1/client", accessToken, map[string]any{"name": name, "public_key": public}, &out)
	}
	if err != nil {
		return out, err
	}
	cfg.AccessToken = out.Token
	cfg.NodeID = out.Node.ID
	cfg.DeviceToken = out.DeviceToken
	cfg.Role = "client"
	return out, nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	configPath, err := profilePath()
	if err != nil {
		fatal(err)
	}
	if os.Args[1] == "exit" || os.Args[1] == "enroll" {
		configPath = filepath.Join(filepath.Dir(configPath), "exit.json")
	}
	config, err := readProfile(configPath)
	if err != nil {
		fatal(err)
	}
	switch os.Args[1] {
	case "login":
		config = login(config, configPath, os.Args[2:])
	case "enroll":
		enroll(config, configPath, os.Args[2:])
	case "logout":
		requireLogin(config)
		if err := call(config.Server, "POST", "/api/v1/auth/logout", config.AccessToken, struct{}{}, nil); err != nil {
			fmt.Fprintln(os.Stderr, "Server sign-out not confirmed:", err)
		}
		config.AccessToken = ""
		config.LastExit = 0
		if err := writeProfile(configPath, config); err != nil {
			fatal(err)
		}
	case "nodes":
		listNodes(config)
	case "connect":
		if err := connect(config, configPath, os.Args[2:]); err != nil {
			fatal(err)
		}
	case "exit":
		exitCommand(config, os.Args[2:])
	case "keygen":
		private, public, err := transport.NewKeyPair()
		if err != nil {
			fatal(err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"private_key": private, "public_key": public})
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println("Meshway self-hosted VPN client")
	fmt.Println("  meshway login --server https://vpn.example --name admin")
	fmt.Println("  meshway logout")

	fmt.Println("  meshway nodes")
	fmt.Println("  meshway connect --exit NODE_ID")
	fmt.Println("  meshway exit run")
}

func profilePath() (string, error) {
	root, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(root, "Meshway")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "profile.json"), nil
}

func readProfile(path string) (profile, error) {
	var cfg profile
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	b, err = unprotectProfile(b)
	if err != nil {
		return profile{}, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return profile{}, fmt.Errorf("read Meshway profile: %w", err)
	}
	return cfg, nil
}

func writeProfile(path string, cfg profile) error {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b, err = protectProfile(b)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func login(cfg profile, configPath string, args []string) profile {
	flags := flag.NewFlagSet("login", flag.ExitOnError)
	server := flags.String("server", cfg.Server, "Meshway HTTPS server")
	name := flags.String("name", cfg.UserName, "account name")
	_ = flags.Parse(args)
	base, err := secureURL(*server)
	if err != nil {
		fatal(err)
	}
	if *name == "" {
		*name = readLine("Username: ")
	}
	password := readSecret("Password: ")
	var result struct {
		User  control.User `json:"user"`
		Token string       `json:"access_token"`
	}
	if err := call(base, "POST", "/api/v1/auth/login", "", map[string]string{"name": *name, "password": password}, &result); err != nil {
		fatal(err)
	}
	if cfg.Server != base || cfg.UserName != result.User.Name {
		cfg = profile{}
	}
	cfg.Server, cfg.UserName, cfg.AccessToken = base, result.User.Name, result.Token
	if result.User.MustChange {
		fmt.Println("The temporary password must be changed before continuing.")
		for {
			next := readSecret("New password (12-128 characters): ")
			again := readSecret("Confirm new password: ")
			if next != again {
				fmt.Println("Passwords did not match.")
				continue
			}
			if err := call(base, "POST", "/api/v1/auth/change-password", cfg.AccessToken, map[string]string{"current": password, "new": next}, nil); err != nil {
				fatal(err)
			}
			break
		}
		fmt.Println("Password changed. Sign in again.")
		cfg.AccessToken = ""
		if err := writeProfile(configPath, cfg); err != nil {
			fatal(err)
		}
		return login(cfg, configPath, []string{"--server", base, "--name", result.User.Name})
	}
	nameLocal, _ := os.Hostname()
	if _, err := enrollClient(base, cfg.AccessToken, nameLocal, &cfg); err != nil {
		fatal(err)
	}
	if err := writeProfile(configPath, cfg); err != nil {
		fatal(err)
	}
	fmt.Println("Signed in as", cfg.UserName)
	return cfg
}
func enroll(cfg profile, configPath string, args []string) {
	f := flag.NewFlagSet("enroll", flag.ExitOnError)
	server := f.String("server", "", "HTTPS server")
	name := f.String("name", "", "device name")
	role := f.String("role", "", "exit")
	f.Parse(args)
	base, e := secureURL(*server)
	if e != nil {
		fatal(e)
	}
	key := os.Getenv("MESHWAY_ENROLLMENT_TOKEN")
	if *role != "exit" || key == "" {
		fatal(errors.New("use the exit script from the portal"))
	}
	private, public, e := transport.NewKeyPair()
	if e != nil {
		fatal(e)
	}
	var out struct {
		Node  control.Node `json:"node"`
		Token string       `json:"device_token"`
	}
	if e := call(base, "POST", "/api/v1/nodes/enroll", "", map[string]string{"token": key, "name": *name, "public_key": public}, &out); e != nil {
		fatal(e)
	}
	n := out.Node
	if e := writeProfile(configPath, profile{Server: base, NodeID: n.ID, Role: n.Role, PrivateKey: private, DeviceToken: out.Token, Address: n.Address, Address6: n.Address6}); e != nil {
		fatal(e)
	}
	fmt.Println("Registered exit", n.ID)
}

func listNodes(cfg profile) {
	requireLogin(cfg)
	var nodes []control.Node
	if err := call(cfg.Server, "GET", "/api/v1/exits", cfg.AccessToken, nil, &nodes); err != nil {
		fatal(err)
	}
	for _, node := range nodes {
		state := "offline"
		if node.Online {
			state = "online"
		}
		if node.Role == "exit" && !node.Approved {
			state += ", pending approval"
		}
		fmt.Printf("%d\t%-6s\t%-28s\t%s\n", node.ID, node.Role, node.Name, state)
	}
}

func connect(cfg profile, path string, args []string) error {
	flags := flag.NewFlagSet("connect", flag.ExitOnError)
	exitID := flags.Int64("exit", cfg.LastExit, "approved online exit node ID")
	_ = flags.Parse(args)
	requireLogin(cfg)
	if cfg.Role != "client" || cfg.NodeID == 0 {
		return errors.New("please sign in again")
	}
	if *exitID == 0 {
		fatal(errors.New("select an exit with --exit NODE_ID"))
	}
	var result struct {
		Relay          relay.Ticket `json:"relay"`
		Status         string       `json:"status"`
		Exit           control.Node `json:"exit"`
		ClientAddress  string       `json:"client_address"`
		ClientAddress6 string       `json:"client_address6"`
		Mode           string       `json:"mode"`
	}
	body := map[string]int64{"client_id": cfg.NodeID, "exit_id": *exitID}
	if err := call(cfg.Server, "POST", "/api/v1/connect", cfg.AccessToken, body, &result); err != nil {
		fatal(err)
	}
	if result.Status != "selected" && result.Status != "connected" {
		fatal(errors.New("server did not select the exit"))
	}
	defer call(cfg.Server, "POST", "/api/v1/disconnect", cfg.AccessToken, struct{}{}, nil)
	if _, e := net.InterfaceByName("MeshwayExit"); e == nil {
		return errors.New("stop sharing this computer before connecting")
	}
	if os.Getenv("MESHWAY_STOP_FILE") == "" && cfg.LastExit != *exitID {
		cfg.LastExit = *exitID
		if e := writeProfile(path, cfg); e != nil {
			return e
		}
	}
	tunnel, err := transport.Start(cfg.PrivateKey, result.Exit.PublicKey, cfg.Server, result.ClientAddress, result.ClientAddress6, result.Relay)
	if err != nil {
		return err
	}
	defer tunnel.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if stopFile := strings.TrimSpace(os.Getenv("MESHWAY_STOP_FILE")); stopFile != "" {
		go watchStopFile(ctx, stop, stopFile)
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	start := time.Now()
	state := "connecting"
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if tunnel.Healthy() {
				if state != "connected" {
					state = "connected"
					fmt.Println("Connected globally through", result.Exit.Name)
				}
			} else if state == "connected" || state == "connecting" && time.Since(start) > 18*time.Second {
				state = "blocked"
				fmt.Println("Relay unavailable. Tunnel retained; disconnect to restore normal networking.")
			}
		}
	}
}

func watchStopFile(ctx context.Context, stop context.CancelFunc, path string) {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := os.Stat(path); err == nil {
				_ = os.Remove(path)
				stop()
				return
			}
		}
	}
}

func exitCommand(cfg profile, args []string) {
	if len(args) != 1 || args[0] != "run" {
		fatal(errors.New("usage: meshway exit run"))
	}
	if cfg.Role != "exit" || cfg.NodeID == 0 {
		fatal(errors.New("run the exit script first"))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Println("Meshway exit is running. Press Ctrl+C to stop sharing this device.")
	if err := exitagent.Run(ctx, cfg.Server, cfg.DeviceToken, cfg.NodeID, cfg.PrivateKey, cfg.Address, cfg.Address6); err != nil {
		fatal(err)
	}
}

func requireLogin(cfg profile) {
	if cfg.Server == "" || cfg.AccessToken == "" {
		fatal(errors.New("sign in first with: meshway login --server https://vpn.example"))
	}
}

func secureURL(raw string) (string, error) {
	if raw != "" && !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	parsed, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || parsed.Host == "" {
		return "", errors.New("invalid Meshway server URL")
	}
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && (parsed.Hostname() == "127.0.0.1" || parsed.Hostname() == "localhost")) {
		return "", errors.New("Meshway requires HTTPS")
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func call(base, method, path, token string, input, output any) error {
	var body *strings.Reader
	if input == nil {
		body = strings.NewReader("")
	} else {
		data, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = strings.NewReader(string(data))
	}
	request, err := http.NewRequest(method, base+path, body)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		detail := &apiError{Status: response.StatusCode}
		_ = json.NewDecoder(response.Body).Decode(detail)
		if detail.Message == "" {
			detail.Message = response.Status
		}
		return detail
	}
	if output == nil {
		return nil
	}
	return json.NewDecoder(response.Body).Decode(output)
}

func readLine(prompt string) string {
	fmt.Print(prompt)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(line)
}

func readSecret(prompt string) string {
	fmt.Print(prompt)
	secret, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		fatal(err)
	}
	return string(secret)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "meshway:", err)
	os.Exit(1)
}
