package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/agent_client"
)

func newFakeAgent(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "service": "aegis-agent", "version": "test"})
	})
	mux.HandleFunc("/api/exec", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"exit_code": 0, "output": "done"})
	})
	mux.HandleFunc("/api/upload", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/api/upload/chunk", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"session_id": "s1", "received": 1, "completed": false})
	})
	mux.HandleFunc("/api/log/search", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"matches": 1})
	})
	mux.HandleFunc("/api/file", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"content": "aGVsbG8="})
	})
	mux.HandleFunc("/api/dir", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": []any{}})
	})
	return httptest.NewServer(mux)
}

func TestOpsProviderInvokeTools(t *testing.T) {
	srv := newFakeAgent(t)
	p, pipeline, node := newOpsTestProvider(t, agent_client.NewClient())
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	node.Host = u.Hostname()
	node.Port = port
	node.TLS = false
	if err := p.nodeSvc.Update(node); err != nil {
		t.Fatalf("update node: %v", err)
	}

	ctx := context.Background()
	nodeArgs := map[string]any{"node_id": float64(node.ID)}

	cases := []struct {
		name string
		req  gateway.CallRequest
		code string
	}{
		{"pipeline_status missing", gateway.CallRequest{ToolName: "pipeline_status"}, "error"},
		{"pipeline_status ok", gateway.CallRequest{ToolName: "pipeline_status", Arguments: map[string]any{"history_id": float64(1)}}, "ok"},
		{"deploy_history", gateway.CallRequest{ToolName: "deploy_history", Arguments: map[string]any{"pipeline_id": float64(pipeline.ID), "limit": float64(5)}}, "ok"},
		{"pipeline_rollback missing", gateway.CallRequest{ToolName: "pipeline_rollback"}, "error"},
		{"node_status missing", gateway.CallRequest{ToolName: "node_status"}, "error"},
		{"node_status ok", gateway.CallRequest{ToolName: "node_status", Arguments: nodeArgs}, "ok"},
		{"execute_command ok", gateway.CallRequest{ToolName: "execute_command", Arguments: map[string]any{"node_id": float64(node.ID), "command": "uptime"}}, "ok"},
		{"execute_command missing node", gateway.CallRequest{ToolName: "execute_command", Arguments: map[string]any{"command": "uptime"}}, "error"},
		{"upload_file plain", gateway.CallRequest{ToolName: "upload_file", Arguments: map[string]any{"node_id": float64(node.ID), "target_path": "/tmp/x", "content": "hello"}}, "ok"},
		{"upload_file base64", gateway.CallRequest{ToolName: "upload_file", Arguments: map[string]any{"node_id": float64(node.ID), "target_path": "/tmp/x", "content": "aGVsbG8=", "encoding": "base64"}}, "ok"},
		{"upload_chunk", gateway.CallRequest{ToolName: "upload_file_chunk", Arguments: map[string]any{"node_id": float64(node.ID), "target_path": "/tmp/x", "content": "aGVsbG8=", "chunk_index": float64(0), "total_chunks": float64(1), "session_id": "s1"}}, "ok"},
		{"search_logs", gateway.CallRequest{ToolName: "search_logs", Arguments: map[string]any{"node_id": float64(node.ID), "path": "/tmp/a.log", "keyword": "ERR"}}, "ok"},
		{"read_file", gateway.CallRequest{ToolName: "read_file", Arguments: map[string]any{"node_id": float64(node.ID), "path": "/tmp/a"}}, "ok"},
		{"list_directory", gateway.CallRequest{ToolName: "list_directory", Arguments: map[string]any{"node_id": float64(node.ID), "path": "/tmp"}}, "ok"},
		{"mysql valid", gateway.CallRequest{ToolName: "mysql_query", Arguments: map[string]any{"sql": "select 1"}}, "ok"},
		{"mysql rejected", gateway.CallRequest{ToolName: "mysql_query", Arguments: map[string]any{"sql": "drop table users"}}, "denied"},
		{"unknown", gateway.CallRequest{ToolName: "nope"}, "error"},
		{"pipeline_run missing", gateway.CallRequest{ToolName: "pipeline_run"}, "error"},
	}
	for _, tc := range cases {
		res, err := p.Invoke(ctx, tc.req)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if res.Code != tc.code {
			t.Fatalf("%s: code = %q, want %q (message %s)", tc.name, res.Code, tc.code, res.Message)
		}
	}
}

func TestResolveNodeByNameAndMissing(t *testing.T) {
	p, _, _ := newOpsTestProvider(t, nil)
	if n, err := p.resolveNode(map[string]any{"node_name": "prod-1"}); err != nil || n == nil {
		t.Fatalf("by name: %v", err)
	}
	if _, err := p.resolveNode(map[string]any{"node_id": float64(9999)}); err == nil {
		t.Fatal("expected error for unknown node id")
	}
	if _, err := p.resolveNode(nil); err == nil {
		t.Fatal("expected error without selector")
	}
	_ = model.Node{}
}

func TestOpsProviderInvokeEdgeBranches(t *testing.T) {
	p, pipeline, _ := newOpsTestProvider(t, agent_client.NewClient())
	ctx := context.Background()
	if res, err := p.Invoke(ctx, gateway.CallRequest{ToolName: "pipeline_run", Arguments: map[string]any{"pipeline_name": "does-not-exist"}}); err != nil || res.Code != "error" {
		t.Fatalf("pipeline_run by missing name: %+v %v", res, err)
	}
	if _, err := p.Invoke(ctx, gateway.CallRequest{ToolName: "pipeline_rollback", Arguments: map[string]any{"pipeline_id": float64(pipeline.ID)}}); err == nil {
		t.Fatal("expected rollback error without artifacts")
	}
	if res, err := p.Invoke(ctx, gateway.CallRequest{ToolName: "mysql_query"}); err != nil || res.Code != "denied" {
		t.Fatalf("empty sql: %+v %v", res, err)
	}
	if res, err := p.Invoke(ctx, gateway.CallRequest{ToolName: "node_status", Arguments: map[string]any{"node_id": float64(9999)}}); err != nil || res.Code != "error" {
		t.Fatalf("node_status unknown: %+v %v", res, err)
	}
}
