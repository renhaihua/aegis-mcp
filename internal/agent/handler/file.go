package handler

import (
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"aegis-mcp/internal/security"
)

// FileHandler handles file and directory operations.
type FileHandler struct {
	pathGuard *security.PathGuard
}

// NewFileHandler creates a new FileHandler.
func NewFileHandler(pg *security.PathGuard) *FileHandler {
	return &FileHandler{pathGuard: pg}
}

// HandleDir handles GET /api/dir — list directory contents.
func (h *FileHandler) HandleDir(w http.ResponseWriter, r *http.Request) {
	dirPath := r.URL.Query().Get("path")
	if dirPath == "" {
		writeError(w, http.StatusBadRequest, "path parameter is required")
		return
	}

	if err := h.pathGuard.Validate(dirPath); err != nil {
		writeError(w, http.StatusForbidden, "path validation failed: %v", err)
		return
	}

	entries, err := os.ReadDir(dirPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read directory: %v", err)
		return
	}

	log.Printf("[file] listing directory %s", dirPath)

	type entryInfo struct {
		Name      string `json:"name"`
		IsDir     bool   `json:"is_dir"`
		Size      int64  `json:"size"`
		SizeHuman string `json:"size_human"`
		Modified  string `json:"modified"`
	}

	var items []entryInfo
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue
		}
		name := entry.Name()
		if entry.IsDir() {
			name += "/"
		}
		items = append(items, entryInfo{
			Name:      name,
			IsDir:     entry.IsDir(),
			Size:      info.Size(),
			SizeHuman: formatSize(info.Size()),
			Modified:  info.ModTime().Format("2006-01-02 15:04:05"),
		})
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"path":    dirPath,
		"entries": items,
		"total":   len(items),
	})
}

// HandleFile handles GET /api/file — read file content.
func (h *FileHandler) HandleFile(w http.ResponseWriter, r *http.Request) {
	filePath := r.URL.Query().Get("path")
	if filePath == "" {
		writeError(w, http.StatusBadRequest, "path parameter is required")
		return
	}

	maxLines := 500
	if ml := r.URL.Query().Get("max_lines"); ml != "" {
		fmt.Sscanf(ml, "%d", &maxLines)
		if maxLines > 5000 {
			maxLines = 5000
		}
	}

	encoding := r.URL.Query().Get("encoding") // "text" (default) or "base64"

	if err := h.pathGuard.Validate(filePath); err != nil {
		writeError(w, http.StatusForbidden, "path validation failed: %v", err)
		return
	}

	fileInfo, err := os.Stat(filePath)
	if err != nil {
		writeError(w, http.StatusNotFound, "cannot access %s: %v", filePath, err)
		return
	}
	if fileInfo.IsDir() {
		writeError(w, http.StatusBadRequest, "%s is a directory, use /api/dir instead", filePath)
		return
	}

	log.Printf("[file] reading %s (maxLines=%d, encoding=%s)", filePath, maxLines, encoding)

	const maxReadBytes = 16 * 1024 * 1024
	if fileInfo.Size() > maxReadBytes && encoding == "base64" {
		writeError(w, http.StatusRequestEntityTooLarge,
			"file is %d bytes; base64 reads are limited to %d bytes", fileInfo.Size(), maxReadBytes)
		return
	}

	var data []byte
	truncated := false
	if fileInfo.Size() > maxReadBytes {
		// Text reads return the tail so large logs remain inspectable without
		// loading the whole file into memory.
		f, err := os.Open(filePath)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "open file: %v", err)
			return
		}
		defer f.Close()
		if _, err := f.Seek(fileInfo.Size()-maxReadBytes, io.SeekStart); err != nil {
			writeError(w, http.StatusInternalServerError, "seek file: %v", err)
			return
		}
		data, err = io.ReadAll(io.LimitReader(f, maxReadBytes))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "read file: %v", err)
			return
		}
		truncated = true
	} else {
		data, err = os.ReadFile(filePath)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "read file: %v", err)
			return
		}
	}

	if encoding == "base64" {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"path":     filePath,
			"size":     fileInfo.Size(),
			"content":  base64.StdEncoding.EncodeToString(data),
			"encoding": "base64",
		})
		return
	}

	content := string(data)
	lines := strings.Split(content, "\n")
	totalLines := len(lines)
	if totalLines > maxLines {
		lines = lines[totalLines-maxLines:]
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"path":        filePath,
		"size":        fileInfo.Size(),
		"total_lines": totalLines,
		"showing":     len(lines),
		"truncated":   truncated,
		"content":     strings.Join(lines, "\n"),
		"encoding":    "text",
	})
}

func formatSize(bytes int64) string {
	const (
		KB = 1024
		MB = KB * 1024
		GB = MB * 1024
	)
	switch {
	case bytes >= GB:
		return fmt.Sprintf("%.1fG", float64(bytes)/float64(GB))
	case bytes >= MB:
		return fmt.Sprintf("%.1fM", float64(bytes)/float64(MB))
	case bytes >= KB:
		return fmt.Sprintf("%.1fK", float64(bytes)/float64(KB))
	default:
		return fmt.Sprintf("%dB", bytes)
	}
}

// EnsureDirExists creates a directory if it doesn't exist.
func EnsureDirExists(dir string) error {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	return os.MkdirAll(absDir, 0755)
}
