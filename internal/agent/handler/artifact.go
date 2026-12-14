package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"aegis-mcp/internal/security"
)

// ArtifactHandler archives built artifacts on the agent node and exposes the
// version list used by rollback.
type ArtifactHandler struct {
	pathGuard  *security.PathGuard
	archiveDir string
	keep       int
}

func NewArtifactHandler(pg *security.PathGuard, archiveDir string, keep int) *ArtifactHandler {
	if keep <= 0 {
		keep = 5
	}
	return &ArtifactHandler{pathGuard: pg, archiveDir: archiveDir, keep: keep}
}

// ArtifactMeta is the on-disk manifest for one archived artifact.
type ArtifactMeta struct {
	ID           string    `json:"id"`
	ArtifactName string    `json:"artifact_name"`
	ModuleName   string    `json:"module_name"`
	CommitHash   string    `json:"commit_hash"`
	Branch       string    `json:"branch"`
	SHA256       string    `json:"sha256"`
	SizeBytes    int64     `json:"size_bytes"`
	StoredPath   string    `json:"stored_path"`
	ArchivedAt   time.Time `json:"archived_at"`
}

type archiveRequest struct {
	SourcePath   string `json:"source_path"`
	ArtifactName string `json:"artifact_name"`
	ModuleName   string `json:"module_name"`
	CommitHash   string `json:"commit_hash"`
	Branch       string `json:"branch"`
	Keep         int    `json:"keep"`
}

// HandleArchive handles POST /api/artifact/archive.
func (h *ArtifactHandler) HandleArchive(w http.ResponseWriter, r *http.Request) {
	var req archiveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: %v", err)
		return
	}
	if strings.TrimSpace(req.SourcePath) == "" {
		writeError(w, http.StatusBadRequest, "source_path is required")
		return
	}
	if err := h.pathGuard.Validate(req.SourcePath); err != nil {
		writeError(w, http.StatusForbidden, "path validation failed: %v", err)
		return
	}
	src, err := os.Open(req.SourcePath)
	if err != nil {
		writeError(w, http.StatusBadRequest, "open source: %v", err)
		return
	}
	defer src.Close()
	stat, err := src.Stat()
	if err != nil {
		writeError(w, http.StatusBadRequest, "stat source: %v", err)
		return
	}
	if stat.IsDir() {
		writeError(w, http.StatusBadRequest, "source_path must be a file")
		return
	}

	name := strings.TrimSpace(req.ArtifactName)
	if name == "" {
		name = filepath.Base(req.SourcePath)
	}
	name = filepath.Base(name)

	hasher := sha256.New()
	if _, err := io.Copy(hasher, src); err != nil {
		writeError(w, http.StatusInternalServerError, "hash source: %v", err)
		return
	}
	sum := hex.EncodeToString(hasher.Sum(nil))
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		writeError(w, http.StatusInternalServerError, "rewind source: %v", err)
		return
	}

	base := fmt.Sprintf("%s-%s", time.Now().Format("20060102-150405.000"), sum[:12])
	dir, id, err := h.createArchiveDir(base)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "create archive dir: %v", err)
		return
	}
	target := filepath.Join(dir, name)
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "create archive file: %v", err)
		return
	}
	written, copyErr := io.Copy(out, src)
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		os.RemoveAll(dir)
		writeError(w, http.StatusInternalServerError, "write archive: %v", firstErr(copyErr, closeErr))
		return
	}

	meta := ArtifactMeta{
		ID:           id,
		ArtifactName: name,
		ModuleName:   req.ModuleName,
		CommitHash:   req.CommitHash,
		Branch:       req.Branch,
		SHA256:       sum,
		SizeBytes:    written,
		StoredPath:   target,
		ArchivedAt:   time.Now(),
	}
	raw, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), raw, 0o644); err != nil {
		os.RemoveAll(dir)
		writeError(w, http.StatusInternalServerError, "write archive metadata: %v", err)
		return
	}

	keep := h.keep
	if req.Keep > 0 {
		keep = req.Keep
	}
	h.cleanup(keep)
	writeJSON(w, http.StatusOK, meta)
}

// createArchiveDir atomically allocates a version directory.
//
// The id combines a millisecond timestamp with a hash prefix, so archiving the
// same artifact twice within the same millisecond (fast successive deploys, or
// concurrent deploys of identical content) would otherwise resolve to the same
// directory, overwrite the earlier artifact and silently collapse two versions
// into one — which breaks rollback history. os.Mkdir is used instead of
// MkdirAll so the existence check and the creation are a single atomic step.
func (h *ArtifactHandler) createArchiveDir(base string) (dir string, id string, err error) {
	if err := os.MkdirAll(h.archiveDir, 0o755); err != nil {
		return "", "", err
	}
	for attempt := 1; attempt <= 100; attempt++ {
		id = base
		if attempt > 1 {
			id = fmt.Sprintf("%s-%d", base, attempt)
		}
		dir = filepath.Join(h.archiveDir, id)
		mkErr := os.Mkdir(dir, 0o755)
		if mkErr == nil {
			return dir, id, nil
		}
		if !errors.Is(mkErr, fs.ErrExist) {
			return "", "", mkErr
		}
	}
	return "", "", fmt.Errorf("could not allocate a unique artifact id for %s", base)
}

// HandleVersions handles GET /api/artifact/versions.
func (h *ArtifactHandler) HandleVersions(w http.ResponseWriter, r *http.Request) {
	module := r.URL.Query().Get("module_name")
	rows, err := h.list()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list archive: %v", err)
		return
	}
	out := make([]ArtifactMeta, 0, len(rows))
	for _, row := range rows {
		if module == "" || row.ModuleName == module {
			out = append(out, row)
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": out, "total": len(out)})
}

// HandleArtifactFile serves an archived file for Server-side integrity checks
// and manual recovery. GET /api/artifact/file?id=<version id>.
func (h *ArtifactHandler) HandleArtifactFile(w http.ResponseWriter, r *http.Request) {
	id := filepath.Base(r.URL.Query().Get("id"))
	if id == "" || id == "." {
		writeError(w, http.StatusBadRequest, "id is required")
		return
	}
	metaPath := filepath.Join(h.archiveDir, id, "meta.json")
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "version not found")
		return
	}
	var meta ArtifactMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		writeError(w, http.StatusInternalServerError, "invalid metadata")
		return
	}
	if err := h.pathGuard.Validate(meta.StoredPath); err != nil {
		writeError(w, http.StatusForbidden, "path validation failed: %v", err)
		return
	}
	http.ServeFile(w, r, meta.StoredPath)
}

func (h *ArtifactHandler) list() ([]ArtifactMeta, error) {
	entries, err := os.ReadDir(h.archiveDir)
	if os.IsNotExist(err) {
		return []ArtifactMeta{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []ArtifactMeta{}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(h.archiveDir, entry.Name(), "meta.json"))
		if err != nil {
			continue
		}
		var meta ArtifactMeta
		if err := json.Unmarshal(raw, &meta); err != nil {
			continue
		}
		out = append(out, meta)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ArchivedAt.After(out[j].ArchivedAt) })
	return out, nil
}

func (h *ArtifactHandler) cleanup(keep int) {
	rows, err := h.list()
	if err != nil {
		return
	}
	for i := keep; i < len(rows); i++ {
		os.RemoveAll(filepath.Join(h.archiveDir, rows[i].ID))
	}
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
