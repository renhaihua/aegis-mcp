package service

import (
	"context"
	"fmt"
	"time"

	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/agent_client"

	"gorm.io/gorm"
)

// NodeService handles managed node CRUD, health/capabilities probing, and agent config push.
type NodeService struct {
	db          *gorm.DB
	agentClient *agent_client.Client
}

// NewNodeService creates a new NodeService.
func NewNodeService(db *gorm.DB, ac *agent_client.Client) *NodeService {
	return &NodeService{db: db, agentClient: ac}
}

// List returns all managed nodes.
func (s *NodeService) List() ([]model.Node, error) {
	var nodes []model.Node
	if err := s.db.Order("environment, group_name, name").Find(&nodes).Error; err != nil {
		return nil, err
	}
	return nodes, nil
}

// Get returns a node by ID.
func (s *NodeService) Get(id uint) (*model.Node, error) {
	var node model.Node
	if err := s.db.First(&node, id).Error; err != nil {
		return nil, err
	}
	return &node, nil
}

// GetByName returns a node by name.
func (s *NodeService) GetByName(name string) (*model.Node, error) {
	var node model.Node
	if err := s.db.Where("name = ?", name).First(&node).Error; err != nil {
		return nil, err
	}
	return &node, nil
}

// Create creates a new node.
func (s *NodeService) Create(node *model.Node) error {
	if node.Port <= 0 {
		node.Port = 9100
	}
	if node.Environment == "" {
		node.Environment = "dev"
	}
	if node.Status == "" {
		node.Status = "unknown"
	}
	return s.db.Create(node).Error
}

// Update saves changes to an existing node.
func (s *NodeService) Update(node *model.Node) error {
	return s.db.Save(node).Error
}

// Delete removes a node by ID.
func (s *NodeService) Delete(id uint) error {
	return s.db.Delete(&model.Node{}, id).Error
}

// CheckHealth probes GET /api/health and updates node status + agent_version.
func (s *NodeService) CheckHealth(ctx context.Context, id uint) (*agent_client.HealthResponse, error) {
	node, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	resp, err := s.agentClient.CheckHealth(ctx, node)
	if err != nil {
		node.Status = "offline"
		node.LastCheckAt = &now
		_ = s.db.Save(node).Error
		return nil, fmt.Errorf("node %s health check failed: %w", node.Name, err)
	}
	node.Status = "online"
	if resp.Version != "" {
		node.AgentVersion = resp.Version
	}
	node.LastCheckAt = &now
	_ = s.db.Save(node).Error
	return resp, nil
}

// ProbeCapabilities calls GET /api/capabilities on the node's agent.
func (s *NodeService) ProbeCapabilities(ctx context.Context, id uint) (*agent_client.Capabilities, error) {
	node, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	return s.agentClient.Capabilities(ctx, node)
}

// BatchCheckHealth checks health of all registered nodes.
func (s *NodeService) BatchCheckHealth(ctx context.Context) map[string]string {
	nodes, _ := s.List()
	results := make(map[string]string, len(nodes))
	for i := range nodes {
		node := &nodes[i]
		now := time.Now()
		resp, err := s.agentClient.CheckHealth(ctx, node)
		if err != nil {
			node.Status = "offline"
			results[node.Name] = "offline"
		} else {
			node.Status = "online"
			if resp.Version != "" {
				node.AgentVersion = resp.Version
			}
			results[node.Name] = "online"
		}
		node.LastCheckAt = &now
		_ = s.db.Save(node).Error
	}
	return results
}

// GetAgentConfig fetches the runtime configuration from the node's agent.
func (s *NodeService) GetAgentConfig(ctx context.Context, id uint) (*agent_client.AgentConfigPayload, error) {
	node, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	return s.agentClient.GetConfig(ctx, node)
}

// UpdateAgentConfig pushes a new runtime configuration to the node's agent.
func (s *NodeService) UpdateAgentConfig(ctx context.Context, id uint, cfg *agent_client.AgentConfigPayload) error {
	node, err := s.Get(id)
	if err != nil {
		return err
	}
	return s.agentClient.UpdateConfig(ctx, node, cfg)
}

// ApplyTemplateToAll pushes the global agent security/upload template to every registered node.
func (s *NodeService) ApplyTemplateToAll(ctx context.Context, sec AgentSecurityTemplate, up AgentUploadTemplate) map[string]string {
	nodes, err := s.List()
	results := make(map[string]string)
	if err != nil {
		results["_error"] = err.Error()
		return results
	}
	payload := &agent_client.AgentConfigPayload{
		Security: agent_client.AgentSecurityConfig{
			AllowedPaths:    sec.AllowedPaths,
			AllowedCommands: sec.AllowedCommands,
			BlockedCommands: sec.BlockedCommands,
		},
		Upload: agent_client.AgentUploadConfig{
			MaxSizeMB:  up.MaxSizeMB,
			ChunkMaxMB: up.ChunkMaxMB,
		},
	}
	for i := range nodes {
		if err := s.agentClient.UpdateConfig(ctx, &nodes[i], payload); err != nil {
			results[nodes[i].Name] = err.Error()
		} else {
			results[nodes[i].Name] = "ok"
		}
	}
	return results
}
