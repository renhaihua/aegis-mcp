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

// Rapid successive archives of identical content must each produce their own
// version: the id is timestamp+hash based, so a same-millisecond collision used
// to overwrite the previous artifact and silently drop a rollback target.
func TestArchiveSameArtifactRapidlyKeepsDistinctVersions(t *testing.T) {
	root := t.TempDir()
	srcDir := t.TempDir()
	src := filepath.Join(srcDir, "app.jar")
	if err := os.WriteFile(src, []byte("identical-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := NewArtifactHandler(security.NewPathGuard([]string{root, srcDir}), root, 20)

	const rounds = 6
	for i := 0; i < rounds; i++ {
		body, _ := json.Marshal(archiveRequest{SourcePath: src, ArtifactName: "app.jar", ModuleName: "default", Keep: 20})
		w := httptest.NewRecorder()
		h.HandleArchive(w, httptest.NewRequest("POST", "/api/artifact/archive", bytes.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("archive %d: status %d body %s", i, w.Code, w.Body.String())
		}
	}

	listW := httptest.NewRecorder()
	h.HandleVersions(listW, httptest.NewRequest("GET", "/api/artifact/versions", nil))
	var list struct {
		Data []ArtifactMeta `json:"data"`
	}
	if err := json.Unmarshal(listW.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode versions: %v", err)
	}
	if len(list.Data) != rounds {
		t.Fatalf("rapid archives kept %d versions, want %d", len(list.Data), rounds)
	}
	seen := make(map[string]bool, len(list.Data))
	for _, meta := range list.Data {
		if seen[meta.ID] {
			t.Fatalf("duplicate artifact id %q", meta.ID)
		}
		seen[meta.ID] = true
		if _, err := os.Stat(meta.StoredPath); err != nil {
			t.Fatalf("artifact %s missing on disk: %v", meta.ID, err)
		}
	}
}
