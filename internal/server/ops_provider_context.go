package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/model"
)

// ResolveContext implements gateway.ContextResolver for OpsProvider. It reads
// the authoritative environment / target set from managed entities so a client
// cannot self-report `environment=dev` while acting on production resources.
func (p *OpsProvider) ResolveContext(_ context.Context, toolName string, args map[string]any) (gateway.ResolvedContext, error) {
	switch toolName {
	case "pipeline_list", "node_list", "repo_list":
		return gateway.ResolvedContext{Environment: "global", StrictOverride: true}, nil

	case "pipeline_run", "pipeline_rollback", "pipeline_status", "pipeline_continue", "deploy_history":
		pl, err := p.resolvePipeline(args)
		if err != nil {
			return gateway.ResolvedContext{}, err
		}
		// Recompute from the target node set: the stored pipelines.environment
		// column is operator-declared metadata and must never be trusted for
		// scope / prod-approval decisions.
		env, err := p.pipelineSvc.EffectiveEnvironment(pl)
		if err != nil {
			return gateway.ResolvedContext{}, fmt.Errorf("resolve pipeline %d environment: %w", pl.ID, err)
		}
		return gateway.ResolvedContext{
			Environment:     env,
			TargetNodeCount: countTargetNodes(pl.TargetNodeIDsJSON),
			StrictOverride:  true,
		}, nil

	case "execute_command", "upload_file", "upload_file_chunk", "search_logs", "read_file", "list_directory", "node_status", "mysql_query":
		node, err := p.resolveNode(args)
		if err != nil {
			// mysql_query may be bound to a datasource instead of a node; in
			// that case there is no authoritative node environment to assert.
			if toolName == "mysql_query" {
				return gateway.ResolvedContext{}, nil
			}
			return gateway.ResolvedContext{}, err
		}
		return gateway.ResolvedContext{
			Environment:     node.Environment,
			GroupName:       node.GroupName,
			TargetNodeCount: 1,
			StrictOverride:  true,
		}, nil
	}
	return gateway.ResolvedContext{}, nil
}

func (p *OpsProvider) resolvePipeline(args map[string]any) (*model.DeployPipeline, error) {
	if hid := argInt(args, "history_id"); hid > 0 {
		detail, err := p.pipelineSvc.GetHistoryDetail(uint(hid))
		if err != nil {
			return nil, fmt.Errorf("resolve history %d: %w", hid, err)
		}
		return p.pipelineSvc.Get(detail.History.PipelineID)
	}
	if pid := argInt(args, "pipeline_id"); pid > 0 {
		return p.pipelineSvc.Get(uint(pid))
	}
	if name := strings.TrimSpace(argStr(args, "pipeline_name")); name != "" {
		return p.pipelineSvc.GetByName(name)
	}
	return nil, fmt.Errorf("pipeline_id, pipeline_name or history_id is required for authoritative context resolution")
}

func countTargetNodes(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 1
	}
	var ids []uint
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return 1
	}
	seen := make(map[uint]struct{}, len(ids))
	for _, id := range ids {
		seen[id] = struct{}{}
	}
	if len(seen) == 0 {
		return 1
	}
	return len(seen)
}
