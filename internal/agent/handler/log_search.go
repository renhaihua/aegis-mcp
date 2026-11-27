package handler

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"aegis-mcp/internal/security"
)

// LogSearchHandler handles log file searching.
type LogSearchHandler struct {
	pathGuard *security.PathGuard
}

// NewLogSearchHandler creates a new LogSearchHandler.
func NewLogSearchHandler(pg *security.PathGuard) *LogSearchHandler {
	return &LogSearchHandler{pathGuard: pg}
}

// HandleLogSearch handles GET /api/log/search. An empty keyword matches
// every line, turning the endpoint into a bounded tail read; a non-empty
// keyword filters case-insensitively as before.
func (h *LogSearchHandler) HandleLogSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	logPath := q.Get("path")
	keyword := q.Get("keyword")
	if logPath == "" {
		writeError(w, http.StatusBadRequest, "path parameter is required")
		return
	}

	maxLines := 50
	if ml := q.Get("lines"); ml != "" {
		if v, err := strconv.Atoi(ml); err == nil {
			maxLines = v
		}
	}
	if maxLines > 500 {
		maxLines = 500
	}
	if maxLines < 1 {
		maxLines = 50
	}

	tail := true
	if t := q.Get("tail"); t == "false" {
		tail = false
	}

	if err := h.pathGuard.Validate(logPath); err != nil {
		writeError(w, http.StatusForbidden, "path validation failed: %v", err)
		return
	}

	fileInfo, err := os.Stat(logPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "cannot access %s: %v", logPath, err)
		return
	}
	if fileInfo.IsDir() {
		writeError(w, http.StatusBadRequest, "%s is a directory, not a file", logPath)
		return
	}

	log.Printf("[log_search] searching %q in %s (tail=%v, maxLines=%d)", keyword, logPath, tail, maxLines)

	f, err := os.Open(logPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "open file: %v", err)
		return
	}
	defer f.Close()

	var reader io.Reader
	if strings.HasSuffix(strings.ToLower(logPath), ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "open gzip reader: %v", err)
			return
		}
		defer gz.Close()
		reader = gz
	} else {
		reader = f
	}

	keywordLower := strings.ToLower(keyword)
	var matches []string
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if keywordLower == "" || strings.Contains(strings.ToLower(line), keywordLower) {
			matches = append(matches, line)
		}
	}
	if err := scanner.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "read file: %v", err)
		return
	}

	if len(matches) == 0 {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"path":    logPath,
			"keyword": keyword,
			"matches": 0,
			"lines":   []string{},
			"message": fmt.Sprintf("No matches found for %q in %s", keyword, logPath),
		})
		return
	}

	var result []string
	if tail && len(matches) > maxLines {
		result = matches[len(matches)-maxLines:]
	} else if len(matches) > maxLines {
		result = matches[:maxLines]
	} else {
		result = matches
	}

	totalFound := len(matches)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"path":    logPath,
		"keyword": keyword,
		"matches": totalFound,
		"showing": len(result),
		"lines":   result,
		"message": fmt.Sprintf("Found %d matches for %q (showing %d)", totalFound, keyword, len(result)),
	})
}
