package server

import (
	"encoding/json"
	"testing"
)

func TestOpsProviderExposesRealSchemas(t *testing.T) {
	p := &OpsProvider{}
	specs := p.Tools()
	if len(specs) == 0 {
		t.Fatal("no tools exposed")
	}
	for _, spec := range specs {
		if spec.Name == "mysql_query" {
			t.Fatalf("mysql_query must not be exposed without a configured datasource")
		}
		if spec.SchemaJSON == "" {
			t.Fatalf("tool %s has empty schema", spec.Name)
		}
		var schema map[string]any
		if err := json.Unmarshal([]byte(spec.SchemaJSON), &schema); err != nil {
			t.Fatalf("tool %s schema is invalid JSON: %v", spec.Name, err)
		}
		if schema["type"] != "object" {
			t.Fatalf("tool %s schema type = %v, want object", spec.Name, schema["type"])
		}
		props, ok := schema["properties"].(map[string]any)
		if !ok {
			t.Fatalf("tool %s has no properties object", spec.Name)
		}
		switch spec.Name {
		case "execute_command":
			if _, ok := props["command"]; !ok {
				t.Fatalf("execute_command schema missing command property")
			}
			if _, ok := props["node_id"]; !ok {
				t.Fatalf("execute_command schema missing node_id property")
			}
		case "pipeline_status":
			if _, ok := props["history_id"]; !ok {
				t.Fatalf("pipeline_status schema missing history_id property")
			}
		}
	}
}

func TestOpsProviderToolNames(t *testing.T) {
	names := map[string]bool{}
	for _, spec := range (&OpsProvider{}).Tools() {
		names[spec.Name] = true
	}
	for _, want := range []string{
		"pipeline_list", "pipeline_run", "pipeline_status", "deploy_history",
		"pipeline_rollback", "node_list", "node_status", "repo_list",
		"execute_command", "upload_file", "upload_file_chunk", "search_logs",
		"read_file", "list_directory",
	} {
		if !names[want] {
			t.Fatalf("expected tool %s to be exposed", want)
		}
	}
}
