package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"meshway/internal/control"
)

func TestNewHandlerServesWebAssetsAndAPI(t *testing.T) {
	root := t.TempDir()
	webDir := filepath.Join(root, "web")
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(webDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "bin", "meshway"), []byte("meshway-linux-binary"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"meshway-windows-amd64.exe": "meshway-windows-binary",
		"wintun.dll":                "wintun-driver",
		"Wintun-LICENSE.txt":        "wintun-license",
	} {
		if err := os.WriteFile(filepath.Join(root, "bin", name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string]string{
		"index.html": "meshway-home",
		"app.js":     "meshway-app",
		"style.css":  "meshway-style",
	} {
		if err := os.WriteFile(filepath.Join(webDir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	api := http.NewServeMux()
	api.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("api-health"))
	})
	handler := newHandler(webDir, api)

	for path, want := range map[string]string{
		"/":                                    "meshway-home",
		"/assets/app.js":                       "meshway-app",
		"/assets/style.css":                    "meshway-style",
		"/downloads/meshway-linux-amd64":       "meshway-linux-binary",
		"/downloads/meshway-windows-amd64.exe": "meshway-windows-binary",
		"/downloads/wintun.dll":                "wintun-driver",
		"/downloads/Wintun-LICENSE.txt":        "wintun-license",
		"/api/v1/health":                       "api-health",
	} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK || recorder.Body.String() != want {
			t.Errorf("GET %s = (%d, %q), want (200, %q)", path, recorder.Code, recorder.Body.String(), want)
		}
	}

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/assets/other.js", nil))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("unexpected asset returned status %d, want 404", recorder.Code)
	}
}

func TestDaemonBootstrapPasswordCanBeOverridden(t *testing.T) {
	store, err := control.OpenStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	password := "generated-vps-password-2027"
	created, err := store.BootstrapAdminWithPassword(password)
	if err != nil || !created {
		t.Fatalf("bootstrap admin: created=%v err=%v", created, err)
	}
	if _, _, _, err := store.Authenticate("admin", "admin"); err == nil {
		t.Fatal("the default password was accepted despite a bootstrap override")
	}
	user, _, _, err := store.Authenticate("admin", password)
	if err != nil || !user.MustChange {
		t.Fatalf("custom bootstrap password did not authenticate as a temporary credential: user=%+v err=%v", user, err)
	}
}
