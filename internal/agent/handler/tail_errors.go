package handler

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
)

var defaultErrorPatterns = []string{
	"ERROR",
	"FATAL",
	"Exception",
	"panic:",
	"Traceback",
	"Caused by:",
}

type tailErrorsRequest struct {
	Path         string   `json:"path"`
	TailLines    int      `json:"tail_lines"`
	ContextLines int      `json:"context_lines"`
	Patterns     []string `json:"patterns"`
	MaxSnippets  int      `json:"max_snippets"`
}

// HandleTailErrors handles POST /api/log/tail-errors.
// It reads the last N lines of a log file (guarded by PathGuard) and extracts
// error/exception/panic snippets with surrounding context lines for AI self-diagnosis.
func (h *LogSearchHandler) HandleTailErrors(w http.ResponseWriter, r *http.Request) {
	var req tailErrorsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: %v", err)
		return
	}
	req.Path = strings.TrimSpace(req.Path)
	if req.Path == "" {
		writeError(w, http.StatusBadRequest, "path is required")
		return
	}
	if err := h.pathGuard.Validate(req.Path); err != nil {
		writeError(w, http.StatusForbidden, "path validation failed: %v", err)
		return
	}

	if req.TailLines <= 0 {
		req.TailLines = 500
	}
	if req.TailLines > 5000 {
		req.TailLines = 5000
	}
	if req.ContextLines <= 0 {
		req.ContextLines = 5
	}
	if req.ContextLines > 30 {
		req.ContextLines = 30
	}
	if req.MaxSnippets <= 0 {
		req.MaxSnippets = 10
	}
	if req.MaxSnippets > 50 {
		req.MaxSnippets = 50
	}
	patterns := req.Patterns
	if len(patterns) == 0 {
		patterns = defaultErrorPatterns
	}
	lowerPatterns := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			lowerPatterns = append(lowerPatterns, strings.ToLower(trimmed))
		}
	}

	info, err := os.Stat(req.Path)
	if err != nil {
		writeError(w, http.StatusNotFound, "cannot access %s: %v", req.Path, err)
		return
	}
	if info.IsDir() {
		writeError(w, http.StatusBadRequest, "%s is a directory, not a file", req.Path)
		return
	}

	f, err := os.Open(req.Path)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "open file: %v", err)
		return
	}
	defer f.Close()

	var reader io.Reader = f
	if strings.HasSuffix(strings.ToLower(req.Path), ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "open gzip reader: %v", err)
			return
		}
		defer gz.Close()
		reader = gz
	}

	// Ring buffer to keep only the last TailLines lines in memory.
	ring := make([]string, req.TailLines)
	count := 0
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		ring[count%req.TailLines] = scanner.Text()
		count++
	}
	if err := scanner.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "read file: %v", err)
		return
	}

	var tail []string
	if count <= req.TailLines {
		tail = ring[:count]
	} else {
		start := count % req.TailLines
		tail = append(append([]string{}, ring[start:]...), ring[:start]...)
	}

	// Find matching line indices and merge overlapping context ranges.
	type span struct{ start, end int }
	var spans []span
	matchedLines := 0
	for i, line := range tail {
		lower := strings.ToLower(line)
		matched := false
		for _, pat := range lowerPatterns {
			if strings.Contains(lower, pat) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		matchedLines++
		s := i - req.ContextLines
		if s < 0 {
			s = 0
		}
		e := i + req.ContextLines
		if e >= len(tail) {
			e = len(tail) - 1
		}
		if len(spans) > 0 && s <= spans[len(spans)-1].end+1 {
			if e > spans[len(spans)-1].end {
				spans[len(spans)-1].end = e
			}
		} else {
			spans = append(spans, span{start: s, end: e})
		}
	}

	if len(spans) > req.MaxSnippets {
		spans = spans[len(spans)-req.MaxSnippets:]
	}

	snippets := make([]string, 0, len(spans))
	for _, sp := range spans {
		snippets = append(snippets, strings.Join(tail[sp.start:sp.end+1], "\n"))
	}

	rawTail := ""
	if len(snippets) == 0 && len(tail) > 0 {
		keep := 40
		if len(tail) < keep {
			keep = len(tail)
		}
		rawTail = strings.Join(tail[len(tail)-keep:], "\n")
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"path":          req.Path,
		"scanned_lines": len(tail),
		"matched_count": matchedLines,
		"snippets":      snippets,
		"raw_tail":      rawTail,
	})
}
