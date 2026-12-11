package handler

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"aegis-mcp/internal/security"
)

func testGuard(t *testing.T) (*security.PathGuard, string) {
	t.Helper()
	dir := t.TempDir()
	return security.NewPathGuard([]string{dir}), dir
}

func doJSON(t *testing.T, h http.HandlerFunc, method, target string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, reader)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h(rr, req)
	return rr
}

func TestHealthAndCommon(t *testing.T) {
	h := NewHealthHandler("1.2.3")
	rr := doJSON(t, h.HandleHealth, http.MethodGet, "/api/health", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "1.2.3") {
		t.Fatalf("health: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, h.HandleSystemInfo, http.MethodGet, "/api/system", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("system info: %d %s", rr.Code, rr.Body.String())
	}

	rec := httptest.NewRecorder()
	writeError(rec, http.StatusBadRequest, "bad %s", "thing")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "bad thing") {
		t.Fatalf("writeError: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	writeSuccess(rec, "done")
	if !strings.Contains(rec.Body.String(), "done") {
		t.Fatalf("writeSuccess: %s", rec.Body.String())
	}
}

func TestExecHandler(t *testing.T) {
	pg, dir := testGuard(t)
	h := NewExecHandler(security.NewCommandGuard(nil, []string{"rm -rf"}), pg)

	if rr := doJSON(t, h.HandleExec, http.MethodPost, "/api/exec", "not-json"); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad json: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleExec, http.MethodPost, "/api/exec", map[string]any{}); rr.Code != http.StatusBadRequest {
		t.Fatalf("empty command: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleExec, http.MethodPost, "/api/exec", map[string]any{"command": "rm -rf /"}); rr.Code != http.StatusForbidden {
		t.Fatalf("dangerous command: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doJSON(t, h.HandleExec, http.MethodPost, "/api/exec", map[string]any{"command": "echo hi; id"}); rr.Code != http.StatusForbidden {
		t.Fatalf("shell control: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleExec, http.MethodPost, "/api/exec", map[string]any{"command": "echo hi", "work_dir": "/etc"}); rr.Code != http.StatusForbidden {
		t.Fatalf("bad workdir: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleExec, http.MethodPost, "/api/exec", map[string]any{"command": "cat /etc/hosts"}); rr.Code != http.StatusForbidden {
		t.Fatalf("path bypass cat /etc/hosts: expected 403, got %d %s", rr.Code, rr.Body.String())
	}
	allowedFile := filepath.Join(dir, "ok.txt")
	if err := os.WriteFile(allowedFile, []byte("hello-agent\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rr := doJSON(t, h.HandleExec, http.MethodPost, "/api/exec", map[string]any{"command": "cat " + allowedFile}); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "hello-agent") {
		t.Fatalf("allowed cat: %d %s", rr.Code, rr.Body.String())
	}
	rr := doJSON(t, h.HandleExec, http.MethodPost, "/api/exec", map[string]any{"command": "echo hi", "work_dir": dir, "timeout": 0})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "hi") {
		t.Fatalf("exec ok: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doJSON(t, h.HandleExec, http.MethodPost, "/api/exec", map[string]any{"command": "false"}); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "exit_code") {
		t.Fatalf("non-zero exit: %d %s", rr.Code, rr.Body.String())
	}
}

func TestFileHandler(t *testing.T) {
	pg, dir := testGuard(t)
	h := NewFileHandler(pg)
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("line1\nline2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}

	if rr := doJSON(t, h.HandleDir, http.MethodGet, "/api/dir", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("dir no path: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleDir, http.MethodGet, "/api/dir?path=/etc", nil); rr.Code != http.StatusForbidden {
		t.Fatalf("dir bad path: %d", rr.Code)
	}
	rr := doJSON(t, h.HandleDir, http.MethodGet, "/api/dir?path="+dir, nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "a.txt") {
		t.Fatalf("dir ok: %d %s", rr.Code, rr.Body.String())
	}

	if rr := doJSON(t, h.HandleFile, http.MethodGet, "/api/file", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("file no path: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleFile, http.MethodGet, "/api/file?path=/etc/passwd", nil); rr.Code != http.StatusForbidden {
		t.Fatalf("file bad path: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleFile, http.MethodGet, "/api/file?path="+filepath.Join(dir, "missing"), nil); rr.Code != http.StatusNotFound {
		t.Fatalf("file missing: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleFile, http.MethodGet, "/api/file?path="+dir, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("file dir: %d", rr.Code)
	}
	rr = doJSON(t, h.HandleFile, http.MethodGet, "/api/file?path="+filepath.Join(dir, "a.txt")+"&max_lines=2", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "line2") {
		t.Fatalf("file text: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, h.HandleFile, http.MethodGet, "/api/file?path="+filepath.Join(dir, "a.txt")+"&encoding=base64", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), base64.StdEncoding.EncodeToString([]byte("line1\n"))) {
		t.Fatalf("file base64: %d %s", rr.Code, rr.Body.String())
	}
	if got := formatSize(1536); !strings.Contains(got, "K") {
		t.Fatalf("formatSize = %q", got)
	}
	if err := EnsureDirExists(filepath.Join(dir, "newdir")); err != nil {
		t.Fatalf("EnsureDirExists: %v", err)
	}
}

func TestLogSearchAndTailErrors(t *testing.T) {
	pg, dir := testGuard(t)
	h := NewLogSearchHandler(pg)
	logPath := filepath.Join(dir, "app.log")
	if err := os.WriteFile(logPath, []byte("INFO ok\nERROR boom\njava.lang.RuntimeException: bad\nINFO done\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if rr := doJSON(t, h.HandleLogSearch, http.MethodGet, "/api/log/search", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("no path: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleLogSearch, http.MethodGet, "/api/log/search?path=/etc/passwd", nil); rr.Code != http.StatusForbidden {
		t.Fatalf("bad path: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleLogSearch, http.MethodGet, "/api/log/search?path="+filepath.Join(dir, "nope"), nil); rr.Code != http.StatusNotFound {
		t.Fatalf("missing: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleLogSearch, http.MethodGet, "/api/log/search?path="+dir, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("dir: %d", rr.Code)
	}
	rr := doJSON(t, h.HandleLogSearch, http.MethodGet, "/api/log/search?path="+logPath+"&keyword=ERROR&lines=10&tail=false", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "boom") {
		t.Fatalf("search: %d %s", rr.Code, rr.Body.String())
	}

	if rr := doJSON(t, h.HandleTailErrors, http.MethodPost, "/api/log/tail-errors", "bad"); rr.Code != http.StatusBadRequest {
		t.Fatalf("tail bad json: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleTailErrors, http.MethodPost, "/api/log/tail-errors", map[string]any{}); rr.Code != http.StatusBadRequest {
		t.Fatalf("tail no path: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleTailErrors, http.MethodPost, "/api/log/tail-errors", map[string]any{"path": "/etc/passwd"}); rr.Code != http.StatusForbidden {
		t.Fatalf("tail bad path: %d", rr.Code)
	}
	rr = doJSON(t, h.HandleTailErrors, http.MethodPost, "/api/log/tail-errors", map[string]any{"path": logPath, "tail_lines": 100, "context_lines": 1, "max_snippets": 2})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "boom") {
		t.Fatalf("tail ok: %d %s", rr.Code, rr.Body.String())
	}
}

func TestMvnHandlerValidation(t *testing.T) {
	pg, dir := testGuard(t)
	h := NewMvnHandler(pg, security.NewCommandGuard(nil, nil))
	if rr := doJSON(t, h.HandleMvnBuild, http.MethodPost, "/api/mvn/build", "bad"); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad json: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleMvnBuild, http.MethodPost, "/api/mvn/build", map[string]any{}); rr.Code != http.StatusBadRequest {
		t.Fatalf("no pom: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleMvnBuild, http.MethodPost, "/api/mvn/build", map[string]any{"pom_path": "/etc"}); rr.Code != http.StatusForbidden {
		t.Fatalf("bad pom path: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleMvnBuild, http.MethodPost, "/api/mvn/build", map[string]any{"pom_path": dir, "profile": "-x"}); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad profile: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleMvnBuild, http.MethodPost, "/api/mvn/build", map[string]any{"pom_path": dir, "goals": "-Dmaven.repo.local=/tmp/x package"}); rr.Code != http.StatusForbidden {
		t.Fatalf("bad goals: %d", rr.Code)
	}
}

func TestUploadHandlers(t *testing.T) {
	pg, dir := testGuard(t)
	h := NewUploadHandler(pg, 1024, 1024)
	target := filepath.Join(dir, "up.bin")

	if rr := doJSON(t, h.HandleUpload, http.MethodPost, "/api/upload", "bad"); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad json: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleUpload, http.MethodPost, "/api/upload", map[string]any{}); rr.Code != http.StatusBadRequest {
		t.Fatalf("no target: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleUpload, http.MethodPost, "/api/upload", map[string]any{"target_path": target}); rr.Code != http.StatusBadRequest {
		t.Fatalf("no content: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleUpload, http.MethodPost, "/api/upload", map[string]any{"target_path": "/etc/x", "content": "aGk="}); rr.Code != http.StatusForbidden {
		t.Fatalf("bad path: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleUpload, http.MethodPost, "/api/upload", map[string]any{"target_path": target, "content": "not-base64!"}); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad base64: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleUpload, http.MethodPost, "/api/upload", map[string]any{"target_path": target, "content": strings.Repeat("A", 3000)}); rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: %d", rr.Code)
	}
	rr := doJSON(t, h.HandleUpload, http.MethodPost, "/api/upload", map[string]any{"target_path": target, "content": base64.StdEncoding.EncodeToString([]byte("hello"))})
	if rr.Code != http.StatusOK {
		t.Fatalf("upload ok: %d %s", rr.Code, rr.Body.String())
	}
	// Overwrite triggers backup path.
	rr = doJSON(t, h.HandleUpload, http.MethodPost, "/api/upload", map[string]any{"target_path": target, "content": base64.StdEncoding.EncodeToString([]byte("hello2"))})
	if rr.Code != http.StatusOK {
		t.Fatalf("upload overwrite: %d %s", rr.Code, rr.Body.String())
	}
	data, _ := os.ReadFile(target)
	if string(data) != "hello2" {
		t.Fatalf("target content = %q", data)
	}

	// Chunk validation.
	if rr := doJSON(t, h.HandleUploadChunk, http.MethodPost, "/api/upload/chunk", map[string]any{"total_chunks": 0}); rr.Code != http.StatusBadRequest {
		t.Fatalf("chunk total: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleUploadChunk, http.MethodPost, "/api/upload/chunk", map[string]any{"total_chunks": 2, "chunk_index": 2, "target_path": target}); rr.Code != http.StatusBadRequest {
		t.Fatalf("chunk index: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleUploadChunk, http.MethodPost, "/api/upload/chunk", map[string]any{"total_chunks": 1, "chunk_index": 0, "target_path": "/etc/x", "content": "aGk="}); rr.Code != http.StatusForbidden {
		t.Fatalf("chunk path: %d", rr.Code)
	}
	rr = doJSON(t, h.HandleUploadChunk, http.MethodPost, "/api/upload/chunk", map[string]any{"total_chunks": 2, "chunk_index": 0, "target_path": target, "content": base64.StdEncoding.EncodeToString([]byte("hello"))})
	if rr.Code != http.StatusOK {
		t.Fatalf("chunk 0: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, h.HandleUploadChunk, http.MethodPost, "/api/upload/chunk", map[string]any{"total_chunks": 2, "chunk_index": 1, "target_path": target, "content": base64.StdEncoding.EncodeToString([]byte("world"))})
	if rr.Code != http.StatusOK {
		t.Fatalf("chunk 1: %d %s", rr.Code, rr.Body.String())
	}
	data, _ = os.ReadFile(target)
	if string(data) != "helloworld" {
		t.Fatalf("assembled = %q", data)
	}
	rr = doJSON(t, h.HandleUploadAssemble, http.MethodPost, "/api/upload/assemble", map[string]any{"target_path": filepath.Join(dir, "missing.bin"), "total_chunks": 2})
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("assemble missing chunks: %d %s", rr.Code, rr.Body.String())
	}

	// A directory at target_path must be refused: renaming it aside would
	// silently destroy the application tree and replace it with one file.
	appDir := filepath.Join(dir, "app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(appDir, "restart.sh")
	if err := os.WriteFile(keep, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, call := range []struct {
		name string
		h    http.HandlerFunc
		body map[string]any
	}{
		{"single", h.HandleUpload, map[string]any{"target_path": appDir, "content": base64.StdEncoding.EncodeToString([]byte("binary"))}},
		{"chunk", h.HandleUploadChunk, map[string]any{"target_path": appDir, "total_chunks": 1, "chunk_index": 0, "content": base64.StdEncoding.EncodeToString([]byte("binary"))}},
		{"assemble", h.HandleUploadAssemble, map[string]any{"target_path": appDir, "total_chunks": 1}},
	} {
		if rr := doJSON(t, call.h, http.MethodPost, "/api/upload", call.body); rr.Code != http.StatusBadRequest {
			t.Fatalf("%s upload onto directory: %d %s", call.name, rr.Code, rr.Body.String())
		}
	}
	if data, err := os.ReadFile(keep); err != nil || string(data) != "#!/bin/sh\n" {
		t.Fatalf("directory contents were modified: %q %v", data, err)
	}
}

func TestArtifactHandler(t *testing.T) {
	pg, dir := testGuard(t)
	archive := filepath.Join(dir, "archive")
	h := NewArtifactHandler(pg, archive, 2)
	src := filepath.Join(dir, "app.jar")
	if err := os.WriteFile(src, []byte("jar-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}

	if rr := doJSON(t, h.HandleArchive, http.MethodPost, "/api/artifact/archive", "bad"); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad json: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleArchive, http.MethodPost, "/api/artifact/archive", map[string]any{}); rr.Code != http.StatusBadRequest {
		t.Fatalf("no source: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleArchive, http.MethodPost, "/api/artifact/archive", map[string]any{"source_path": "/etc/passwd"}); rr.Code != http.StatusForbidden {
		t.Fatalf("bad source: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleArchive, http.MethodPost, "/api/artifact/archive", map[string]any{"source_path": dir}); rr.Code != http.StatusBadRequest {
		t.Fatalf("dir source: %d", rr.Code)
	}
	rr := doJSON(t, h.HandleArchive, http.MethodPost, "/api/artifact/archive", map[string]any{"source_path": src, "artifact_name": "app.jar", "module_name": "api", "commit_hash": "abc", "branch": "main"})
	if rr.Code != http.StatusOK {
		t.Fatalf("archive: %d %s", rr.Code, rr.Body.String())
	}
	var meta ArtifactMeta
	if err := json.Unmarshal(rr.Body.Bytes(), &meta); err != nil {
		t.Fatalf("decode meta: %v (%s)", err, rr.Body.String())
	}
	if meta.SHA256 == "" || meta.ID == "" {
		t.Fatalf("meta = %+v", meta)
	}

	rr = doJSON(t, h.HandleVersions, http.MethodGet, "/api/artifact/versions", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), meta.ID) {
		t.Fatalf("versions: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doJSON(t, h.HandleArtifactFile, http.MethodGet, "/api/artifact/file", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("file no id: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleArtifactFile, http.MethodGet, "/api/artifact/file?id=missing", nil); rr.Code != http.StatusNotFound {
		t.Fatalf("file missing: %d", rr.Code)
	}
	rr = doJSON(t, h.HandleArtifactFile, http.MethodGet, "/api/artifact/file?id="+meta.ID, nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "jar-bytes") {
		t.Fatalf("file ok: %d %s", rr.Code, rr.Body.String())
	}
}

func TestGitHandlers(t *testing.T) {
	pg, dir := testGuard(t)
	h := NewGitHandler(pg)
	repo := filepath.Join(dir, "repo")
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "init", "-q", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	if out, err := exec.Command("git", "-C", repo, "commit", "-q", "--allow-empty", "-m", "init").CombinedOutput(); err != nil {
		_ = out // commit may fail without identity; status still works
	}

	if rr := doJSON(t, h.HandleGitPull, http.MethodPost, "/api/git/pull", "bad"); rr.Code != http.StatusBadRequest {
		t.Fatalf("pull bad json: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleGitPull, http.MethodPost, "/api/git/pull", map[string]any{}); rr.Code != http.StatusBadRequest {
		t.Fatalf("pull no repo: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleGitPull, http.MethodPost, "/api/git/pull", map[string]any{"repo_path": repo}); rr.Code != http.StatusBadRequest {
		t.Fatalf("pull no branch: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleGitPull, http.MethodPost, "/api/git/pull", map[string]any{"repo_path": repo, "branch": "-bad"}); rr.Code != http.StatusBadRequest {
		t.Fatalf("pull bad branch: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleGitPull, http.MethodPost, "/api/git/pull", map[string]any{"repo_path": repo, "branch": "main", "remote": "-x"}); rr.Code != http.StatusBadRequest {
		t.Fatalf("pull bad remote: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleGitPull, http.MethodPost, "/api/git/pull", map[string]any{"repo_path": "/etc", "branch": "main"}); rr.Code != http.StatusForbidden {
		t.Fatalf("pull bad path: %d", rr.Code)
	}

	if rr := doJSON(t, h.HandleGitBranches, http.MethodGet, "/api/git/branches", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("branches no path: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleGitBranches, http.MethodGet, "/api/git/branches?repo_path=/etc", nil); rr.Code != http.StatusForbidden {
		t.Fatalf("branches bad path: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleGitBranches, http.MethodGet, "/api/git/branches?repo_path="+repo, nil); rr.Code != http.StatusOK {
		t.Fatalf("branches ok: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doJSON(t, h.HandleGitStatus, http.MethodGet, "/api/git/status", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("status no path: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleGitStatus, http.MethodGet, "/api/git/status?repo_path=/etc", nil); rr.Code != http.StatusForbidden {
		t.Fatalf("status bad path: %d", rr.Code)
	}
	if rr := doJSON(t, h.HandleGitStatus, http.MethodGet, "/api/git/status?repo_path="+repo, nil); rr.Code != http.StatusOK {
		t.Fatalf("status ok: %d %s", rr.Code, rr.Body.String())
	}
}

func TestHealthCheckHandler(t *testing.T) {
	pg, dir := testGuard(t)
	h := NewHealthCheckHandler(pg)
	if rr := doJSON(t, h.HandleHealthCheck, http.MethodPost, "/api/healthcheck", "bad"); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad json: %d", rr.Code)
	}
	rr := doJSON(t, h.HandleHealthCheck, http.MethodPost, "/api/healthcheck", map[string]any{"type": "http", "url": "http://127.0.0.1:1", "timeout_seconds": 1})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ok":false`) {
		t.Fatalf("http unhealthy: %d %s", rr.Code, rr.Body.String())
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()
	rr = doJSON(t, h.HandleHealthCheck, http.MethodPost, "/api/healthcheck", map[string]any{"type": "http", "url": srv.URL, "expect_status": 200, "timeout_seconds": 2})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ok":true`) {
		t.Fatalf("http healthy: %d %s", rr.Code, rr.Body.String())
	}
	logPath := filepath.Join(dir, "hc.log")
	_ = os.WriteFile(logPath, []byte("started ok\n"), 0o644)
	rr = doJSON(t, h.HandleHealthCheck, http.MethodPost, "/api/healthcheck", map[string]any{"type": "log", "log_path": logPath, "keyword": "started", "timeout_seconds": 1})
	if rr.Code != http.StatusOK {
		t.Fatalf("log check: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doJSON(t, h.HandleHealthCheck, http.MethodPost, "/api/healthcheck", map[string]any{"type": "log", "log_path": "/etc/passwd"}); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ok":false`) {
		t.Fatalf("log guard: %d %s", rr.Code, rr.Body.String())
	}
}

func TestMvnBuildSuccess(t *testing.T) {
	binDir := t.TempDir()
	script := filepath.Join(binDir, "mvn")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho built-ok\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	pg, dir := testGuard(t)
	h := NewMvnHandler(pg, security.NewCommandGuard(nil, nil))
	rr := doJSON(t, h.HandleMvnBuild, http.MethodPost, "/api/mvn/build", map[string]any{
		"pom_path": dir, "goals": "package -DskipTests", "timeout": 30,
	})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "built-ok") {
		t.Fatalf("mvn build: %d %s", rr.Code, rr.Body.String())
	}
}

func TestGitPullSuccess(t *testing.T) {
	base := t.TempDir()
	remote := filepath.Join(base, "remote.git")
	work := filepath.Join(base, "work")
	run := func(dir string, args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	run(base, "init", "--bare", remote)
	run(base, "init", work)
	run(work, "config", "user.email", "t@example.com")
	run(work, "config", "user.name", "t")
	run(work, "checkout", "-b", "main")
	os.WriteFile(filepath.Join(work, "a.txt"), []byte("one"), 0644)
	run(work, "add", ".")
	run(work, "commit", "-m", "init")
	run(work, "remote", "add", "origin", remote)
	run(work, "push", "-u", "origin", "main")

	clone := filepath.Join(base, "clone")
	run(base, "clone", remote, clone)
	h := NewGitHandler(security.NewPathGuard([]string{base}))
	rr := doJSON(t, h.HandleGitPull, http.MethodPost, "/api/git/pull", map[string]any{
		"repo_path": clone, "branch": "main", "remote": "origin", "timeout": 30,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("git pull: %d %s", rr.Code, rr.Body.String())
	}
}

func TestArtifactFirstErr(t *testing.T) {
	errA := errors.New("a")
	if got := firstErr(nil, errA); !errors.Is(got, errA) {
		t.Fatalf("firstErr = %v", got)
	}
	if got := firstErr(nil, nil); got != nil {
		t.Fatalf("firstErr nil = %v", got)
	}
}

func TestWriteFileAtomicError(t *testing.T) {
	if err := writeFileAtomic(filepath.Join(t.TempDir(), "missing", "f"), []byte("x"), 0644); err == nil {
		t.Fatal("expected error for missing parent dir")
	}
}

func TestHealthCheckLogOffsetBaseline(t *testing.T) {
	pg, dir := testGuard(t)
	h := NewHealthCheckHandler(pg)
	logPath := filepath.Join(dir, "app.log")
	if err := os.WriteFile(logPath, []byte("started ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// BaselineOnly reports the current offset without scanning.
	rr := doJSON(t, h.HandleHealthCheck, http.MethodPost, "/api/healthcheck", map[string]any{
		"type": "log", "log_path": logPath, "keyword": "started", "baseline_only": true,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("baseline: %d %s", rr.Code, rr.Body.String())
	}
	var base struct {
		OK        bool   `json:"ok"`
		LogOffset int64  `json:"log_offset"`
		LogInode  uint64 `json:"log_inode"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &base); err != nil {
		t.Fatal(err)
	}
	if !base.OK || base.LogOffset != int64(len("started ok\n")) {
		t.Fatalf("unexpected baseline: %+v", base)
	}

	// Probing from that offset must NOT match the pre-existing line: the file
	// has not been appended to yet.
	rr = doJSON(t, h.HandleHealthCheck, http.MethodPost, "/api/healthcheck", map[string]any{
		"type": "log", "log_path": logPath, "keyword": "started",
		"since_offset": base.LogOffset, "since_inode": base.LogInode, "timeout_seconds": 1,
	})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ok":false`) {
		t.Fatalf("stale line should not satisfy the probe: %d %s", rr.Code, rr.Body.String())
	}

	// Appending the keyword after the baseline satisfies the probe.
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("started ok again\n")
	_ = f.Close()
	rr = doJSON(t, h.HandleHealthCheck, http.MethodPost, "/api/healthcheck", map[string]any{
		"type": "log", "log_path": logPath, "keyword": "again",
		"since_offset": base.LogOffset, "since_inode": base.LogInode, "timeout_seconds": 1,
	})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ok":true`) {
		t.Fatalf("fresh line should satisfy the probe: %d %s", rr.Code, rr.Body.String())
	}

	// Rotation (new inode) resets the scan to the beginning even when the new
	// file is larger than the old baseline offset.
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte("started fresh rotation\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rr = doJSON(t, h.HandleHealthCheck, http.MethodPost, "/api/healthcheck", map[string]any{
		"type": "log", "log_path": logPath, "keyword": "fresh",
		"since_offset": base.LogOffset, "since_inode": base.LogInode, "timeout_seconds": 1,
	})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ok":true`) {
		t.Fatalf("rotated log should be rescanned: %d %s", rr.Code, rr.Body.String())
	}
}
