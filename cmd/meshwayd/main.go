package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"meshway/internal/control"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "admin-reset" {
		resetAdmin()
		return
	}
	if len(os.Args) > 1 {
		log.Fatal("usage: meshwayd [admin-reset]")
	}
	state := env("MESHWAY_STATE", "/var/lib/meshway")
	if err := os.MkdirAll(state, 0700); err != nil {
		log.Fatal("create state directory")
	}
	store, err := control.OpenStore(filepath.Join(state, "meshway.json"))
	if err != nil {
		log.Fatal("open state database")
	}
	defer store.Close()
	if _, err := store.BootstrapAdminWithPassword(env("MESHWAY_BOOTSTRAP_PASSWORD", "admin")); err != nil {
		log.Fatal("bootstrap administrator")
	}
	exitPortText := env("MESHWAY_RELAY_PORT", "51901")
	exitPort, err := strconv.Atoi(exitPortText)
	if err != nil || exitPort < 1 || exitPort > 65535 {
		log.Fatal("MESHWAY_RELAY_PORT must be between 1 and 65535")
	}
	go store.SyncRelay(context.Background(), env("MESHWAY_RELAY_SOCKET", "/run/meshway-relay/control.sock"))
	api := control.NewHTTPServerWithExitPort(store, nil, exitPort)
	server := &http.Server{Addr: env("MESHWAY_LISTEN", "127.0.0.1:19444"), Handler: newHandler(env("MESHWAY_WEB_DIR", filepath.Join(filepath.Dir(os.Args[0]), "web")), api.Handler()), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Printf("Meshway API listening on %s", server.Addr)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal("serve Meshway API")
	}
}

func newHandler(webDir string, api http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(webDir, "index.html"))
	})
	mux.HandleFunc("GET /assets/app.js", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(webDir, "app.js"))
	})
	mux.HandleFunc("GET /assets/style.css", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(webDir, "style.css"))
	})
	mux.HandleFunc("GET /downloads/meshway-linux-amd64", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="meshway-linux-amd64"`)
		http.ServeFile(w, r, filepath.Join(filepath.Dir(webDir), "bin", "meshway"))
	})
	mux.HandleFunc("GET /downloads/meshway-windows-amd64.exe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="meshway-windows-amd64.exe"`)
		http.ServeFile(w, r, filepath.Join(filepath.Dir(webDir), "bin", "meshway-windows-amd64.exe"))
	})
	mux.HandleFunc("GET /downloads/wintun.dll", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="wintun.dll"`)
		http.ServeFile(w, r, filepath.Join(filepath.Dir(webDir), "bin", "wintun.dll"))
	})
	mux.HandleFunc("GET /downloads/Wintun-LICENSE.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.ServeFile(w, r, filepath.Join(filepath.Dir(webDir), "bin", "Wintun-LICENSE.txt"))
	})
	mux.Handle("/api/", api)
	return headers(mux)
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
		next.ServeHTTP(w, r)
	})
}

func resetAdmin() {
	state := env("MESHWAY_STATE", "/var/lib/meshway")
	path := filepath.Join(state, "meshway.json")
	if _, err := os.Stat(path); err != nil {
		log.Fatal("read account database")
	}
	password := os.Getenv("MESHWAY_ADMIN_PASSWORD")
	if path := os.Getenv("MESHWAY_ADMIN_PASSWORD_FILE"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			log.Fatal("read administrator password file")
		}
		password = strings.TrimRight(string(data), "\r\n")
	}
	if password == "" {
		log.Fatal("set MESHWAY_ADMIN_PASSWORD_FILE for offline administrator recovery")
	}
	store, err := control.OpenStore(path)
	if err != nil {
		log.Fatal("open account database")
	}
	if err = store.ResetAdminPassword("admin", password); err != nil {
		store.Close()
		log.Fatal("reset administrator password")
	}
	if err = store.Close(); err != nil {
		log.Fatal("close account database")
	}
	fmt.Println("Administrator password reset. Sign in once and change the temporary password in the portal.")
}
