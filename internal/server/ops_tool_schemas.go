package server

// Built-in tool JSON Schemas. The gateway forwards these verbatim to MCP
// tools/list so agents can see real parameters instead of a two-field stub.

const nodeSelectorSchema = `
      "node_id": {"type": "integer", "description": "Target node ID"},
      "node_name": {"type": "string", "description": "Target node name (alternative to node_id)"}`

var opsToolSchemas = map[string]string{
	"pipeline_list": `{"type":"object","properties":{},"additionalProperties":false}`,
	"pipeline_run": `{"type":"object","properties":{
      "pipeline_id": {"type":"integer","description":"Pipeline ID"},
      "pipeline_name": {"type":"string","description":"Pipeline name (alternative to pipeline_id)"},
      "branch": {"type":"string","description":"Git branch to build"},
      "idempotency_key": {"type":"string","description":"Optional dedup token: retrying with the same key returns the existing run instead of deploying twice"},
      "wait_seconds": {"type":"integer","minimum":0,"maximum":30,"description":"Block up to N seconds for completion; default 0 returns immediately with history_id (poll pipeline_status)"}
    },"additionalProperties":false}`,
	"pipeline_status": `{"type":"object","properties":{
      "history_id": {"type":"integer","description":"Deploy history ID"}
    },"required":["history_id"],"additionalProperties":false}`,
	"deploy_history": `{"type":"object","properties":{
      "pipeline_id": {"type":"integer","description":"Pipeline ID"},
      "limit": {"type":"integer","minimum":1,"maximum":200,"description":"Maximum histories to return"}
    },"additionalProperties":false}`,
	"pipeline_rollback": `{"type":"object","properties":{
      "pipeline_id": {"type":"integer","description":"Pipeline ID"},
      "artifact_id": {"type":"integer","description":"Archived artifact ID to roll back to (latest verified artifact when omitted)"},
      "idempotency_key": {"type":"string","description":"Optional dedup token for retries"},
      "wait_seconds": {"type":"integer","minimum":0,"maximum":30,"description":"Block up to N seconds for completion; default 0 returns immediately with history_id"}
    },"required":["pipeline_id"],"additionalProperties":false}`,
	"node_list": `{"type":"object","properties":{},"additionalProperties":false}`,
	"node_status": `{"type":"object","properties":{` + nodeSelectorSchema + `
    },"additionalProperties":false}`,
	"repo_list": `{"type":"object","properties":{},"additionalProperties":false}`,
	"execute_command": `{"type":"object","properties":{` + nodeSelectorSchema + `,
      "command": {"type":"string","description":"Command and arguments (no shell metacharacters)"},
      "work_dir": {"type":"string","description":"Working directory on the node"},
      "timeout": {"type":"integer","minimum":1,"maximum":3600,"description":"Timeout in seconds"}
    },"required":["command"],"additionalProperties":false}`,
	"upload_file": `{"type":"object","properties":{` + nodeSelectorSchema + `,
      "target_path": {"type":"string","description":"Absolute destination path"},
      "content": {"type":"string","description":"File content (UTF-8, or base64 when encoding=base64)"},
      "encoding": {"type":"string","enum":["utf8","base64"],"description":"Content encoding"}
    },"required":["target_path","content"],"additionalProperties":false}`,
	"upload_file_chunk": `{"type":"object","properties":{` + nodeSelectorSchema + `,
      "target_path": {"type":"string","description":"Absolute destination path"},
      "content": {"type":"string","description":"Base64-encoded chunk"},
      "chunk_index": {"type":"integer","minimum":0},
      "total_chunks": {"type":"integer","minimum":1},
      "file_md5": {"type":"string","description":"MD5 of the complete file"},
      "session_id": {"type":"string","description":"Chunk upload session ID"}
    },"required":["target_path","content","chunk_index","total_chunks"],"additionalProperties":false}`,
	"search_logs": `{"type":"object","properties":{` + nodeSelectorSchema + `,
      "path": {"type":"string","description":"Log file path on the node"},
      "keyword": {"type":"string","description":"Keyword to search"},
      "lines": {"type":"integer","minimum":1,"maximum":5000,"description":"Number of matching lines (default 100)"}
    },"required":["path"],"additionalProperties":false}`,
	"read_file": `{"type":"object","properties":{` + nodeSelectorSchema + `,
      "path": {"type":"string","description":"Absolute file path on the node"}
    },"required":["path"],"additionalProperties":false}`,
	"list_directory": `{"type":"object","properties":{` + nodeSelectorSchema + `,
      "path": {"type":"string","description":"Absolute directory path on the node"}
    },"required":["path"],"additionalProperties":false}`,
}

func opsToolSchema(name string) string {
	return opsToolSchemas[name]
}
