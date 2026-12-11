// Package audit contains request metadata helpers and redaction utilities used
// by the MCP, REST and Agent audit paths. It has no database dependency so it
// can be imported from low-level packages without creating loops.
package audit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	maxStringLen = 2048
	maxTotalLen  = 8192
)

type ctxKey int

const (
	metaKey ctxKey = iota
	traceKey
)

// Meta describes who initiated a request and how it arrived.
type Meta struct {
	ClientIP   string
	UserAgent  string
	SessionID  string
	Source     string // sse / internal_call / rest / ops / agent / direct
	TraceID    string
	ActorType  string // user / agent / system
	ActorID    uint
	ActorName  string
	ToolScopes []string
}

// WithMeta stores request metadata in ctx.
func WithMeta(ctx context.Context, meta Meta) context.Context {
	return context.WithValue(ctx, metaKey, meta)
}

// MetaFrom returns request metadata from ctx.
func MetaFrom(ctx context.Context) Meta {
	if ctx == nil {
		return Meta{}
	}
	if meta, ok := ctx.Value(metaKey).(Meta); ok {
		return meta
	}
	return Meta{}
}

// WithTraceID attaches a trace ID to ctx.
func WithTraceID(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, traceKey, traceID)
}

// ActorIDPtr returns the actor ID as a pointer for convenience when building
// model records that store an optional numeric actor.
func (m Meta) ActorIDPtr() *uint {
	if m.ActorID == 0 {
		return nil
	}
	id := m.ActorID
	return &id
}

// TraceID returns the trace ID stored in ctx, if any.
func TraceID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if id, ok := ctx.Value(traceKey).(string); ok {
		return id
	}
	return ""
}

// NewTraceID returns a short random trace identifier.
func NewTraceID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "trace-unknown"
	}
	return hex.EncodeToString(buf)
}

// TargetFromArgs derives a short target description from tool arguments.
func TargetFromArgs(args map[string]interface{}) string {
	if len(args) == 0 {
		return ""
	}
	for _, key := range []string{"node", "target_node", "pipeline_id", "repo_id", "history_id", "path", "target_path"} {
		if v, ok := args[key]; ok {
			return fmt.Sprintf("%s=%v", key, v)
		}
	}
	return ""
}

// Redact converts an arbitrary value to a JSON string with secrets removed and
// oversized values truncated.
func Redact(v interface{}) string {
	sanitized := sanitize(v)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(sanitized); err != nil {
		return Truncate(fmt.Sprintf("%v", sanitized), maxTotalLen)
	}
	return Truncate(strings.TrimSpace(buf.String()), maxTotalLen)
}

// Truncate limits s to n bytes without cutting a UTF-8 sequence in half.
func Truncate(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("…(truncated,%dB)", len(s))
}

// RedactText scrubs inline secrets from a plain (non-JSON) string such as an
// error message and caps its length for safe audit storage.
func RedactText(s string) string {
	return Truncate(redactInlineSecrets(s), maxStringLen)
}

func sanitize(v interface{}) interface{} {
	switch val := v.(type) {
	case nil:
		return nil
	case map[string]interface{}:
		out := make(map[string]interface{}, len(val))
		for k, item := range val {
			out[k] = sanitizeField(k, item)
		}
		return out
	case []interface{}:
		out := make([]interface{}, 0, len(val))
		for _, item := range val {
			out = append(out, sanitize(item))
		}
		return out
	case json.RawMessage:
		var decoded interface{}
		if err := json.Unmarshal(val, &decoded); err == nil {
			return sanitize(decoded)
		}
		return Truncate(string(val), maxStringLen)
	case []byte:
		return fmt.Sprintf("<binary %d bytes>", len(val))
	case string:
		return sanitizeString(val)
	case bool, int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, float32, float64:
		// Scalar JSON values pass through untouched; the default branch below
		// round-trips composites into these types, so this case also guarantees
		// termination of the recursion.
		return val
	default:
		// Structs and other composite values: round-trip through JSON so
		// field-level redaction (password/token/content keys, oversized
		// strings) still applies to typed results like gateway.CallResult.
		if b, err := json.Marshal(val); err == nil {
			var decoded interface{}
			if err := json.Unmarshal(b, &decoded); err == nil {
				return sanitize(decoded)
			}
		}
		return Truncate(fmt.Sprintf("%v", val), maxStringLen)
	}
}

func sanitizeField(key string, value interface{}) interface{} {
	lower := strings.ToLower(key)
	switch {
	case strings.Contains(lower, "content"):
		if s, ok := value.(string); ok {
			return fmt.Sprintf("<omitted %d chars>", len(s))
		}
	case strings.Contains(lower, "password"), strings.Contains(lower, "passwd"),
		strings.Contains(lower, "token"), strings.Contains(lower, "secret"),
		strings.Contains(lower, "authorization"), strings.Contains(lower, "cookie"),
		strings.Contains(lower, "api_key"), strings.Contains(lower, "private_key"),
		strings.Contains(lower, "dsn"):
		return "<redacted>"
	}
	return sanitize(value)
}

func sanitizeString(s string) string {
	if len(s) > 512 && looksBase64(s) {
		return fmt.Sprintf("<base64 %d bytes>", len(s))
	}
	s = redactInlineSecrets(s)
	return Truncate(s, maxStringLen)
}

func looksBase64(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '+', r == '/', r == '=', r == '\n', r == '\r':
		default:
			return false
		}
	}
	return true
}

func redactInlineSecrets(s string) string {
	lower := strings.ToLower(s)
	if idx := strings.Index(lower, "bearer "); idx >= 0 {
		end := idx + len("bearer ")
		for end < len(s) && s[end] != ' ' && s[end] != '"' && s[end] != '\n' {
			end++
		}
		s = s[:idx] + "Bearer <redacted>" + s[end:]
	}
	return s
}
