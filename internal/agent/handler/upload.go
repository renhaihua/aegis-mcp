package handler

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"aegis-mcp/internal/security"
)

const (
	maxTotalChunks      = 10000
	stagingTTL          = 24 * time.Hour
	maxBackups          = 5
	freeMemoryThreshold = 16 * 1024 * 1024
)

// targetLocks serializes staging/assembly per target path.
var targetLocks = struct {
	sync.Mutex
	m map[string]*sync.Mutex
}{m: make(map[string]*sync.Mutex)}

func lockTarget(path string) func() {
	targetLocks.Lock()
	mu, ok := targetLocks.m[path]
	if !ok {
		mu = &sync.Mutex{}
		targetLocks.m[path] = mu
	}
	targetLocks.Unlock()
	mu.Lock()
	return mu.Unlock
}

// ensureFileTarget fails closed when the upload target already exists as a
// directory. os.Rename over a directory moves the whole tree aside (and
// rotateBackups may then delete it), so a mis-configured deploy_path such as
// "/opt/app" would silently destroy the application directory and replace it
// with a single artifact file. Refuse instead of guessing.
func ensureFileTarget(targetPath string) error {
	info, err := os.Lstat(targetPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("target_path %q is an existing directory; uploads write a single file, so specify the full destination file (for example %q) or use a trailing slash to place the artifact inside the directory", targetPath, filepath.Join(targetPath, "artifact.bin"))
	}
	return nil
}

// UploadHandler handles file upload operations (single + chunked).
type UploadHandler struct {
	pathGuard     *security.PathGuard
	maxSizeBytes  int64
	chunkMaxBytes int64
}

// NewUploadHandler creates a new UploadHandler.
func NewUploadHandler(pg *security.PathGuard, maxSizeBytes, chunkMaxBytes int64) *UploadHandler {
	return &UploadHandler{pathGuard: pg, maxSizeBytes: maxSizeBytes, chunkMaxBytes: chunkMaxBytes}
}

// UploadRequest is the JSON body for POST /api/upload.
type UploadRequest struct {
	ContentB64 string `json:"content"`
	TargetPath string `json:"target_path"`
	Backup     *bool  `json:"backup"`
}

// HandleUpload handles single-shot file upload.
func (h *UploadHandler) HandleUpload(w http.ResponseWriter, r *http.Request) {
	var req UploadRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: %v", err)
		return
	}

	if req.TargetPath == "" {
		writeError(w, http.StatusBadRequest, "target_path is required")
		return
	}
	if req.ContentB64 == "" {
		writeError(w, http.StatusBadRequest, "content is required")
		return
	}

	backup := true
	if req.Backup != nil {
		backup = *req.Backup
	}

	if err := h.pathGuard.Validate(req.TargetPath); err != nil {
		writeError(w, http.StatusForbidden, "path validation failed: %v", err)
		return
	}
	if err := ensureFileTarget(req.TargetPath); err != nil {
		writeError(w, http.StatusBadRequest, "%v", err)
		return
	}

	// Size check before decoding.
	b64Len := int64(len(req.ContentB64))
	padding := int64(0)
	if b64Len >= 1 && req.ContentB64[b64Len-1] == '=' {
		padding++
		if b64Len >= 2 && req.ContentB64[b64Len-2] == '=' {
			padding++
		}
	}
	if est := b64Len*3/4 - padding; est > h.maxSizeBytes {
		writeError(w, http.StatusRequestEntityTooLarge,
			"file too large: ~%d bytes exceeds limit of %d bytes", est, h.maxSizeBytes)
		return
	}

	data, err := base64.StdEncoding.DecodeString(req.ContentB64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid base64 content: %v", err)
		return
	}
	if int64(len(data)) > h.maxSizeBytes {
		writeError(w, http.StatusRequestEntityTooLarge,
			"file too large: %d bytes exceeds limit of %d bytes", len(data), h.maxSizeBytes)
		return
	}

	dir := filepath.Dir(req.TargetPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		writeError(w, http.StatusInternalServerError, "create directory: %v", err)
		return
	}

	var backupPath string
	if backup {
		if _, err := os.Stat(req.TargetPath); err == nil {
			backupPath = req.TargetPath + ".bak." + time.Now().Format("20060102150405")
			if err := os.Rename(req.TargetPath, backupPath); err != nil {
				writeError(w, http.StatusInternalServerError, "backup existing file: %v", err)
				return
			}
			log.Printf("[upload] backed up %s -> %s", req.TargetPath, backupPath)
			rotateBackups(req.TargetPath, maxBackups)
		}
	}

	if err := writeFileAtomic(req.TargetPath, data, 0644); err != nil {
		if backupPath != "" {
			if rbErr := os.Rename(backupPath, req.TargetPath); rbErr != nil {
				log.Printf("[upload] warning: restore backup %s: %v", backupPath, rbErr)
			}
		}
		writeError(w, http.StatusInternalServerError, "write file: %v", err)
		return
	}

	log.Printf("[upload] uploaded %s (%d bytes)", req.TargetPath, len(data))
	if len(data) > freeMemoryThreshold {
		debug.FreeOSMemory()
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
		"path":    req.TargetPath,
		"size":    len(data),
		"message": fmt.Sprintf("File uploaded successfully to %s (%d bytes)", req.TargetPath, len(data)),
	})
}

// ChunkUploadRequest is the JSON body for POST /api/upload/chunk.
type ChunkUploadRequest struct {
	TargetPath  string `json:"target_path"`
	ContentB64  string `json:"content"`
	ChunkIndex  int    `json:"chunk_index"`
	TotalChunks int    `json:"total_chunks"`
	FileMD5     string `json:"file_md5"`
	SessionID   string `json:"session_id"`
	Backup      *bool  `json:"backup"`
}

// HandleUploadChunk handles one chunk of a chunked upload.
func (h *UploadHandler) HandleUploadChunk(w http.ResponseWriter, r *http.Request) {
	var req ChunkUploadRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: %v", err)
		return
	}

	if req.TotalChunks < 1 || req.TotalChunks > maxTotalChunks {
		writeError(w, http.StatusBadRequest, "total_chunks must be between 1 and %d", maxTotalChunks)
		return
	}
	if req.ChunkIndex < 0 || req.ChunkIndex >= req.TotalChunks {
		writeError(w, http.StatusBadRequest, "chunk_index must be in [0, %d)", req.TotalChunks)
		return
	}
	if err := h.pathGuard.Validate(req.TargetPath); err != nil {
		writeError(w, http.StatusForbidden, "path validation failed: %v", err)
		return
	}
	if err := ensureFileTarget(req.TargetPath); err != nil {
		writeError(w, http.StatusBadRequest, "%v", err)
		return
	}

	data, err := base64.StdEncoding.DecodeString(req.ContentB64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid base64 content: %v", err)
		return
	}
	if int64(len(data)) > h.chunkMaxBytes {
		writeError(w, http.StatusRequestEntityTooLarge,
			"chunk too large: %d bytes exceeds limit of %d bytes", len(data), h.chunkMaxBytes)
		return
	}

	partsDir := req.TargetPath + ".parts"
	metaPath := partsDir + "/_meta"

	unlock := lockTarget(req.TargetPath)
	defer unlock()

	// Cleanup expired staging.
	if info, err := os.Stat(partsDir); err == nil && time.Since(info.ModTime()) > stagingTTL {
		os.RemoveAll(partsDir)
		log.Printf("[upload/chunk] removed expired staging dir for %s", req.TargetPath)
	}

	wantMeta := strings.TrimSpace(fmt.Sprintf("%d\t%s", req.TotalChunks, req.SessionID))
	if _, err := os.Stat(partsDir); err == nil {
		meta, merr := os.ReadFile(metaPath)
		if merr != nil || strings.TrimSpace(string(meta)) != wantMeta {
			os.RemoveAll(partsDir)
			log.Printf("[upload/chunk] staging reset for %s", req.TargetPath)
		}
	}
	if err := os.MkdirAll(partsDir, 0755); err != nil {
		writeError(w, http.StatusInternalServerError, "create staging dir: %v", err)
		return
	}
	if err := os.WriteFile(metaPath, []byte(wantMeta), 0644); err != nil {
		writeError(w, http.StatusInternalServerError, "write staging meta: %v", err)
		return
	}

	partPath := fmt.Sprintf("%s/%06d", partsDir, req.ChunkIndex)
	if err := os.WriteFile(partPath, data, 0644); err != nil {
		writeError(w, http.StatusInternalServerError, "write chunk: %v", err)
		return
	}
	log.Printf("[upload/chunk] stored chunk %d/%d (%d bytes) for %s",
		req.ChunkIndex+1, req.TotalChunks, len(data), req.TargetPath)

	if len(data) > freeMemoryThreshold {
		debug.FreeOSMemory()
	}

	// Check completeness.
	var missing []string
	for i := 0; i < req.TotalChunks; i++ {
		p := fmt.Sprintf("%s/%06d", partsDir, i)
		if _, err := os.Stat(p); err != nil {
			missing = append(missing, fmt.Sprintf("%d", i))
			if len(missing) >= 10 {
				missing = append(missing, "...")
				break
			}
		}
	}
	if len(missing) > 0 {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success":  true,
			"complete": false,
			"message":  fmt.Sprintf("Chunk %d/%d stored, awaiting remaining chunks; missing %s", req.ChunkIndex+1, req.TotalChunks, strings.Join(missing, ",")),
		})
		return
	}

	// All chunks present, assemble.
	backup := true
	if req.Backup != nil {
		backup = *req.Backup
	}
	result, err := h.assemble(req.TargetPath, partsDir, req.TotalChunks, req.FileMD5, backup)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "assemble: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// AssembleRequest is the JSON body for POST /api/upload/assemble.
type AssembleRequest struct {
	TargetPath  string `json:"target_path"`
	TotalChunks int    `json:"total_chunks"`
	FileMD5     string `json:"file_md5"`
	Backup      *bool  `json:"backup"`
}

// HandleUploadAssemble triggers assembly of a previously uploaded chunk set.
func (h *UploadHandler) HandleUploadAssemble(w http.ResponseWriter, r *http.Request) {
	var req AssembleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: %v", err)
		return
	}

	if err := h.pathGuard.Validate(req.TargetPath); err != nil {
		writeError(w, http.StatusForbidden, "path validation failed: %v", err)
		return
	}
	if err := ensureFileTarget(req.TargetPath); err != nil {
		writeError(w, http.StatusBadRequest, "%v", err)
		return
	}

	backup := true
	if req.Backup != nil {
		backup = *req.Backup
	}
	partsDir := req.TargetPath + ".parts"

	unlock := lockTarget(req.TargetPath)
	defer unlock()

	result, err := h.assemble(req.TargetPath, partsDir, req.TotalChunks, req.FileMD5, backup)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "assemble: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *UploadHandler) assemble(targetPath, partsDir string, totalChunks int, fileMD5 string, backup bool) (map[string]interface{}, error) {
	tmpPath := targetPath + ".uploading"

	if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
		return nil, fmt.Errorf("create directory: %w", err)
	}

	out, err := os.Create(tmpPath)
	if err != nil {
		return nil, fmt.Errorf("create temp file: %w", err)
	}
	hasher := md5.New()
	writer := io.MultiWriter(out, hasher)
	buf := make([]byte, 4*1024*1024)
	var total int64
	for i := 0; i < totalChunks; i++ {
		p := fmt.Sprintf("%s/%06d", partsDir, i)
		part, err := os.Open(p)
		if err != nil {
			out.Close()
			os.Remove(tmpPath)
			return nil, fmt.Errorf("open chunk %d: %w", i, err)
		}
		n, err := io.CopyBuffer(writer, part, buf)
		part.Close()
		if err != nil {
			out.Close()
			os.Remove(tmpPath)
			return nil, fmt.Errorf("assemble chunk %d: %w", i, err)
		}
		total += n
	}
	if err := out.Close(); err != nil {
		os.Remove(tmpPath)
		return nil, fmt.Errorf("finalize temp file: %w", err)
	}

	actualMD5 := hex.EncodeToString(hasher.Sum(nil))
	if fileMD5 != "" && actualMD5 != fileMD5 {
		os.Remove(tmpPath)
		return nil, fmt.Errorf("MD5 mismatch: expected %s, got %s", fileMD5, actualMD5)
	}

	if backup {
		if _, err := os.Stat(targetPath); err == nil {
			backupPath := targetPath + ".bak." + time.Now().Format("20060102150405")
			if err := os.Rename(targetPath, backupPath); err != nil {
				os.Remove(tmpPath)
				return nil, fmt.Errorf("backup existing file: %w", err)
			}
			rotateBackups(targetPath, maxBackups)
		}
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		return nil, fmt.Errorf("move file into place: %w", err)
	}
	os.RemoveAll(partsDir)

	log.Printf("[upload] assembled %s (%d bytes, md5=%s)", targetPath, total, actualMD5)
	if total > freeMemoryThreshold {
		debug.FreeOSMemory()
	}

	msg := fmt.Sprintf("File assembled at %s (%d bytes, md5=%s)", targetPath, total, actualMD5)
	if fileMD5 != "" {
		msg += " [verified]"
	}

	return map[string]interface{}{
		"success":  true,
		"complete": true,
		"path":     targetPath,
		"size":     total,
		"md5":      actualMD5,
		"message":  msg,
	}, nil
}

// writeFileAtomic writes via a temp file in the same directory and renames it
// into place, so a crash or ENOSPC never leaves a truncated target file.
func writeFileAtomic(target string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

func rotateBackups(targetPath string, keep int) {
	dir := filepath.Dir(targetPath)
	base := filepath.Base(targetPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var backups []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, base+".bak.") {
			backups = append(backups, filepath.Join(dir, name))
		}
	}
	if len(backups) <= keep {
		return
	}
	sort.Strings(backups)
	for _, old := range backups[:len(backups)-keep] {
		if err := os.Remove(old); err != nil {
			log.Printf("[upload] warning: remove old backup %s: %v", old, err)
		}
	}
}
