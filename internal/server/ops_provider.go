package server

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"
	"aegis-mcp/internal/server/agent_client"
	"aegis-mcp/internal/server/service"
)

// OpsProvider implements gateway.Provider for all Built-in Ops Runtime MCP tools.
type OpsProvider struct {
	nodeSvc     *service.NodeService
	repoSvc     *service.RepositoryService
	pipelineSvc *service.PipelineService
	artifactSvc *service.ArtifactService
	agentClient *agent_client.Client
	sqlGuard    *security.SQLGuard
}

func NewOpsProvider(
	nodeSvc *service.NodeService,
	repoSvc *service.RepositoryService,
	pipelineSvc *service.PipelineService,
	artifactSvc *service.ArtifactService,
	ac *agent_client.Client,
) *OpsProvider {
	return &OpsProvider{
		nodeSvc:     nodeSvc,
		repoSvc:     repoSvc,
		pipelineSvc: pipelineSvc,
		artifactSvc: artifactSvc,
		agentClient: ac,
		sqlGuard:    security.NewSQLGuard(),
	}
}

func (p *OpsProvider) Name() string { return "builtin_ops" }

func (p *OpsProvider) Tools() []gateway.ToolSpec {
	// mysql_query is intentionally not exposed: no datasource execution path is
	// configured yet, so exposing it would be a ghost tool (AUD-05).
	specs := []gateway.ToolSpec{
		{Provider: p.Name(), Name: "pipeline_list", Description: "List all configured deploy pipelines", HighRisk: false},
		{Provider: p.Name(), Name: "pipeline_run", Description: "Build, upload, restart, health-check and auto-return failure logs", HighRisk: true},
		{Provider: p.Name(), Name: "pipeline_status", Description: "Query status and per-node logs of a deploy history", HighRisk: false},
		{Provider: p.Name(), Name: "deploy_history", Description: "List recent deploy histories for a pipeline", HighRisk: false},
		{Provider: p.Name(), Name: "pipeline_rollback", Description: "SHA256-verified rollback to an archived artifact version", HighRisk: true},
		{Provider: p.Name(), Name: "node_list", Description: "List all managed aegis-agent nodes", HighRisk: false},
		{Provider: p.Name(), Name: "node_status", Description: "Check live health and capabilities of a target node", HighRisk: false},
		{Provider: p.Name(), Name: "repo_list", Description: "List all configured Git repositories", HighRisk: false},
		{Provider: p.Name(), Name: "execute_command", Description: "Execute guarded command on target aegis-agent node", HighRisk: true},
		{Provider: p.Name(), Name: "upload_file", Description: "Upload file to target aegis-agent node", HighRisk: true},
		{Provider: p.Name(), Name: "upload_file_chunk", Description: "Upload chunked file to target aegis-agent node", HighRisk: true},
		{Provider: p.Name(), Name: "search_logs", Description: "Search log files on target aegis-agent node", HighRisk: false},
		{Provider: p.Name(), Name: "read_file", Description: "Read file contents on target aegis-agent node", HighRisk: false},
		{Provider: p.Name(), Name: "list_directory", Description: "List directory entries on target aegis-agent node", HighRisk: false},
	}
	for i := range specs {
		specs[i].SchemaJSON = opsToolSchema(specs[i].Name)
	}
	return specs
}

func (p *OpsProvider) Invoke(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	args := req.Arguments
	switch req.ToolName {
	case "pipeline_list":
		items, err := p.pipelineSvc.List()
		if err != nil {
			return gateway.CallResult{}, err
		}
		return gateway.CallResult{Code: "ok", Data: items}, nil

	case "pipeline_run":
		pid := uint(argInt(args, "pipeline_id"))
		if pid == 0 {
			if name := argStr(args, "pipeline_name"); name != "" {
				if pl, err := p.pipelineSvc.GetByName(name); err == nil {
					pid = pl.ID
				}
			}
		}
		if pid == 0 {
			return gateway.CallResult{Code: "error", Message: "pipeline_id or pipeline_name is required"}, nil
		}
		trigger := "agent"
		if strings.EqualFold(req.ActorType, "user") {
			trigger = "manual"
		}
		// A long build must not block the MCP call: enqueue, return the
		// history_id, and let the caller poll pipeline_status.
		accepted, err := p.pipelineSvc.Enqueue(ctx, pid, argStr(args, "branch"), trigger, req.ActorName, argStr(args, "idempotency_key"))
		if err != nil {
			return busyOrError(err)
		}
		return p.finishAccepted(ctx, accepted, argInt(args, "wait_seconds"))

	case "pipeline_status":
		hid := uint(argInt(args, "history_id"))
		if hid == 0 {
			return gateway.CallResult{Code: "error", Message: "history_id is required"}, nil
		}
		detail, err := p.pipelineSvc.GetHistoryDetail(hid)
		if err != nil {
			return gateway.CallResult{}, err
		}
		return gateway.CallResult{Code: "ok", Data: detail, FailureLogs: detail.FailureLogs}, nil

	case "deploy_history":
		pid := uint(argInt(args, "pipeline_id"))
		limit := argInt(args, "limit")
		items, err := p.pipelineSvc.ListHistories(pid, limit)
		if err != nil {
			return gateway.CallResult{}, err
		}
		return gateway.CallResult{Code: "ok", Data: items}, nil

	case "pipeline_continue":
		// Internal, non-MCP-exposed action used by the REST facade so that
		// resuming a paused batch rollout is governed by the same pipeline.
		hid := uint(argInt(args, "history_id"))
		if hid == 0 {
			return gateway.CallResult{Code: "error", Message: "history_id is required"}, nil
		}
		res, err := p.pipelineSvc.ContinueBatch(ctx, hid)
		if err != nil {
			return gateway.CallResult{}, err
		}
		return gateway.CallResult{Code: "ok", Message: "batch continued", Data: res}, nil

	case "pipeline_rollback":
		pid := uint(argInt(args, "pipeline_id"))
		aid := uint(argInt(args, "artifact_id"))
		if pid == 0 {
			return gateway.CallResult{Code: "error", Message: "pipeline_id is required"}, nil
		}
		accepted, err := p.pipelineSvc.EnqueueRollback(ctx, pid, aid, req.ActorName, argStr(args, "idempotency_key"))
		if err != nil {
			return busyOrError(err)
		}
		return p.finishAccepted(ctx, accepted, argInt(args, "wait_seconds"))

	case "node_list":
		items, err := p.nodeSvc.List()
		if err != nil {
			return gateway.CallResult{}, err
		}
		return gateway.CallResult{Code: "ok", Data: items}, nil

	case "node_status":
		node, err := p.resolveNode(args)
		if err != nil {
			return gateway.CallResult{Code: "error", Message: err.Error()}, nil
		}
		health, err := p.nodeSvc.CheckHealth(ctx, node.ID)
		if err != nil {
			return gateway.CallResult{}, err
		}
		return gateway.CallResult{Code: "ok", Data: health}, nil

	case "repo_list":
		items, err := p.repoSvc.List()
		if err != nil {
			return gateway.CallResult{}, err
		}
		return gateway.CallResult{Code: "ok", Data: items}, nil

	case "execute_command":
		node, err := p.resolveNode(args)
		if err != nil {
			return gateway.CallResult{Code: "error", Message: err.Error()}, nil
		}
		resp, err := p.agentClient.ExecCommand(ctx, node, &agent_client.ExecRequest{
			Command: argStr(args, "command"),
			WorkDir: argStr(args, "work_dir"),
			Timeout: argInt(args, "timeout"),
		})
		if err != nil {
			return gateway.CallResult{}, err
		}
		return gateway.CallResult{Code: "ok", Data: resp}, nil

	case "upload_file":
		node, err := p.resolveNode(args)
		if err != nil {
			return gateway.CallResult{Code: "error", Message: err.Error()}, nil
		}
		content := argStr(args, "content")
		if argStr(args, "encoding") != "base64" {
			content = base64.StdEncoding.EncodeToString([]byte(content))
		}
		if err := p.agentClient.UploadFile(ctx, node, &agent_client.UploadRequest{
			ContentB64: content,
			TargetPath: argStr(args, "target_path"),
		}); err != nil {
			return gateway.CallResult{}, err
		}
		return gateway.CallResult{Code: "ok", Message: "file uploaded"}, nil

	case "upload_file_chunk":
		node, err := p.resolveNode(args)
		if err != nil {
			return gateway.CallResult{Code: "error", Message: err.Error()}, nil
		}
		res, err := p.agentClient.UploadChunk(ctx, node, &agent_client.ChunkUploadRequest{
			TargetPath:  argStr(args, "target_path"),
			ContentB64:  argStr(args, "content"),
			ChunkIndex:  argInt(args, "chunk_index"),
			TotalChunks: argInt(args, "total_chunks"),
			FileMD5:     argStr(args, "file_md5"),
			SessionID:   argStr(args, "session_id"),
		})
		if err != nil {
			return gateway.CallResult{}, err
		}
		return gateway.CallResult{Code: "ok", Data: res}, nil

	case "search_logs":
		node, err := p.resolveNode(args)
		if err != nil {
			return gateway.CallResult{Code: "error", Message: err.Error()}, nil
		}
		lines := argInt(args, "lines")
		if lines <= 0 {
			lines = 100
		}
		resp, err := p.agentClient.SearchLog(ctx, node, argStr(args, "path"), argStr(args, "keyword"), lines)
		if err != nil {
			return gateway.CallResult{}, err
		}
		return gateway.CallResult{Code: "ok", Data: resp}, nil

	case "read_file":
		node, err := p.resolveNode(args)
		if err != nil {
			return gateway.CallResult{Code: "error", Message: err.Error()}, nil
		}
		data, err := p.agentClient.DownloadFile(ctx, node, argStr(args, "path"))
		if err != nil {
			return gateway.CallResult{}, err
		}
		return gateway.CallResult{Code: "ok", Data: map[string]any{"content": string(data), "bytes": len(data)}}, nil

	case "list_directory":
		node, err := p.resolveNode(args)
		if err != nil {
			return gateway.CallResult{Code: "error", Message: err.Error()}, nil
		}
		resp, err := p.agentClient.ListDir(ctx, node, argStr(args, "path"))
		if err != nil {
			return gateway.CallResult{}, err
		}
		return gateway.CallResult{Code: "ok", Data: resp}, nil

	case "mysql_query":
		sqlStr := argStr(args, "sql")
		if err := p.sqlGuard.Validate(sqlStr); err != nil {
			return gateway.CallResult{Code: "denied", Message: "SQLGuard rejected query: " + err.Error()}, nil
		}
		return gateway.CallResult{
			Code:    "ok",
			Message: "SQLGuard validated read-only query (configure target MySQL DSN on node/connection to execute)",
			Data:    map[string]any{"validated_sql": strings.TrimSpace(sqlStr)},
		}, nil

	default:
		return gateway.CallResult{Code: "error", Message: fmt.Sprintf("unknown builtin_ops tool: %s", req.ToolName)}, nil
	}
}

// busyOrError maps an enqueue failure to an AI-native tool result. A pipeline
// that already has an active run is not an error: the caller simply has to
// poll the existing history_id.
func busyOrError(err error) (gateway.CallResult, error) {
	var busy *service.PipelineBusyError
	if errors.As(err, &busy) {
		return gateway.CallResult{
			Code:    "busy",
			Message: busy.Error(),
			Data: map[string]any{
				"pipeline_id": busy.PipelineID,
				"history_id":  busy.HistoryID,
				"status":      busy.Status,
			},
		}, nil
	}
	return gateway.CallResult{}, err
}

// finishAccepted renders the result of a queued run. wait_seconds is a
// compatibility convenience for simple clients: with 0 (the default) the call
// returns immediately with code=accepted and the caller polls pipeline_status.
func (p *OpsProvider) finishAccepted(ctx context.Context, accepted *service.PipelineAccepted, waitSeconds int) (gateway.CallResult, error) {
	if accepted == nil {
		return gateway.CallResult{Code: "error", Message: "pipeline enqueue returned no history"}, nil
	}
	if waitSeconds < 0 {
		waitSeconds = 0
	}
	if waitSeconds > service.MaxPipelineWaitSeconds {
		waitSeconds = service.MaxPipelineWaitSeconds
	}
	if waitSeconds == 0 {
		msg := fmt.Sprintf("pipeline run accepted (history_id=%d, status=%s); poll pipeline_status with this history_id for the result", accepted.HistoryID, accepted.Status)
		if accepted.Deduplicated {
			msg = fmt.Sprintf("duplicate request: an existing run was returned (history_id=%d, status=%s); poll pipeline_status for the result", accepted.HistoryID, accepted.Status)
		}
		return gateway.CallResult{Code: "accepted", Message: msg, Data: accepted}, nil
	}
	detail, finished, err := p.pipelineSvc.WaitForRun(ctx, accepted.HistoryID, time.Duration(waitSeconds)*time.Second)
	if err != nil {
		return gateway.CallResult{}, err
	}
	if !finished {
		return gateway.CallResult{
			Code:    "accepted",
			Message: fmt.Sprintf("pipeline still running after %ds (history_id=%d); poll pipeline_status for the result", waitSeconds, accepted.HistoryID),
			Data:    detail,
		}, nil
	}
	if detail.History.Status == "failed" {
		return gateway.CallResult{
			Code:        "deploy_failed",
			Message:     "pipeline execution failed; inspect failure_logs to diagnose and fix",
			FailureLogs: detail.FailureLogs,
			Data:        detail,
		}, nil
	}
	return gateway.CallResult{Code: "ok", Message: "pipeline status: " + detail.History.Status, Data: detail}, nil
}

func (p *OpsProvider) resolveNode(args map[string]any) (*model.Node, error) {
	if id := uint(argInt(args, "node_id")); id > 0 {
		return p.nodeSvc.Get(id)
	}
	if name := argStr(args, "node_name"); name != "" {
		return p.nodeSvc.GetByName(name)
	}
	return nil, fmt.Errorf("node_id or node_name is required")
}

func argStr(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	v, _ := args[key].(string)
	return strings.TrimSpace(v)
}

func argInt(args map[string]any, key string) int {
	if args == nil {
		return 0
	}
	switch n := args[key].(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	default:
		return 0
	}
}
