package main

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"meshway/internal/control"
)

func main() {
	state := env("MESHWAY_STATE", "/var/lib/meshway")
	if err := os.MkdirAll(state, 0700); err != nil {
		log.Fatal("create state directory")
	}
	store, err := control.OpenStore(filepath.Join(state, "meshway.json"))
	if err != nil {
		log.Fatal("open state database")
	}
	defer store.Close()
	if _, err := store.BootstrapAdmin(); err != nil {
		log.Fatal("bootstrap administrator")
	}
	api := control.NewHTTPServer(store, nil)
	mux := http.NewServeMux()
	webDir := env("MESHWAY_WEB_DIR", filepath.Join(filepath.Dir(os.Args[0]), "web"))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.ServeFile(w, r, filepath.Join(webDir, "index.html"))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			name := strings.TrimPrefix(r.URL.Path, "/assets/")
			if name != "app.js" && name != "style.css" {
				http.NotFound(w, r)
				return
			}
			http.ServeFile(w, r, filepath.Join(webDir, name))
			return
		}
		http.NotFound(w, r)
	})
	mux.Handle("/api/", api.Handler())
	server := &http.Server{Addr: env("MESHWAY_LISTEN", "127.0.0.1:19444"), Handler: headers(mux), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Printf("Meshway API listening on %s", server.Addr)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal("serve Meshway API")
	}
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
