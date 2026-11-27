package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"aegis-mcp/internal/security"
)

func TestArtifactArchiveAndVersions(t *testing.T) {
	root := t.TempDir()
	srcDir := t.TempDir()
	src := filepath.Join(srcDir, "app.jar")
	if err := os.WriteFile(src, []byte("artifact-v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := NewArtifactHandler(security.NewPathGuard([]string{root, srcDir}), root, 2)
	body, _ := json.Marshal(archiveRequest{SourcePath: src, ArtifactName: "app.jar", ModuleName: "default", CommitHash: "c1"})
	req := httptest.NewRequest("POST", "/api/artifact/archive", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.HandleArchive(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("archive status %d: %s", w.Code, w.Body.String())
	}
	var meta ArtifactMeta
	if err := json.Unmarshal(w.Body.Bytes(), &meta); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if meta.SHA256 == "" || meta.SizeBytes != int64(len("artifact-v1")) {
		t.Fatalf("meta wrong: %+v", meta)
	}
	listReq := httptest.NewRequest("GET", "/api/artifact/versions", nil)
	listW := httptest.NewRecorder()
	h.HandleVersions(listW, listReq)
	var list struct {
		Data []ArtifactMeta `json:"data"`
	}
	json.Unmarshal(listW.Body.Bytes(), &list)
	if len(list.Data) != 1 || list.Data[0].ID != meta.ID {
		t.Fatalf("versions list wrong: %+v", list)
	}

	// Retention keeps only the newest 2.
	for i := 0; i < 2; i++ {
		body, _ := json.Marshal(archiveRequest{SourcePath: src, ArtifactName: "app.jar", Keep: 2})
		req := httptest.NewRequest("POST", "/api/artifact/archive", bytes.NewReader(body))
		w := httptest.NewRecorder()
		h.HandleArchive(w, req)
	}
	listW = httptest.NewRecorder()
	h.HandleVersions(listW, httptest.NewRequest("GET", "/api/artifact/versions", nil))
	json.Unmarshal(listW.Body.Bytes(), &list)
	if len(list.Data) != 2 {
		t.Fatalf("retention kept %d, want 2", len(list.Data))
	}
}

func TestHealthCheckHTTPAndLog(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer up.Close()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	os.WriteFile(logPath, []byte("started\nready to serve\n"), 0o644)
	h := NewHealthCheckHandler(security.NewPathGuard([]string{dir}))

	cases := []struct {
		name string
		req  HealthCheckRequest
		ok   bool
	}{
		{"http", HealthCheckRequest{Type: "http", URL: up.URL, ExpectStatus: 204, TimeoutSeconds: 2}, true},
		{"http-status", HealthCheckRequest{Type: "http", URL: up.URL, ExpectStatus: 200, TimeoutSeconds: 2}, false},
		{"log-ok", HealthCheckRequest{Type: "log", LogPath: logPath, Keyword: "ready to serve"}, true},
		{"log-missing", HealthCheckRequest{Type: "log", LogPath: logPath, Keyword: "not there"}, false},
		{"unsupported", HealthCheckRequest{Type: "ftp"}, false},
	}
	for _, tc := range cases {
		body, _ := json.Marshal(tc.req)
		w := httptest.NewRecorder()
		h.HandleHealthCheck(w, httptest.NewRequest("POST", "/api/healthcheck", bytes.NewReader(body)))
		var resp HealthCheckResponse
		json.Unmarshal(w.Body.Bytes(), &resp)
		if resp.OK != tc.ok {
			t.Fatalf("%s: ok=%v want %v (%s)", tc.name, resp.OK, tc.ok, resp.Message)
		}
	}
}
