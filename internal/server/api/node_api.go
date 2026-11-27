package api

import (
	"net/http"
	"strconv"

	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/agent_client"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

type nodeInput struct {
	Name        string `json:"name"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Token       string `json:"token"`
	TLS         bool   `json:"tls"`
	Environment string `json:"environment"`
	GroupName   string `json:"group_name"`
}

// NodeHandler serves /api/nodes endpoints.
type NodeHandler struct {
	nodeSvc *service.NodeService
}

func NewNodeHandler(nodeSvc *service.NodeService) *NodeHandler {
	return &NodeHandler{nodeSvc: nodeSvc}
}

func (h *NodeHandler) List(c *gin.Context) {
	nodes, err := h.nodeSvc.List()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": nodes, "total": len(nodes)})
}

func (h *NodeHandler) Create(c *gin.Context) {
	var in nodeInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if in.Name == "" || in.Host == "" || in.Token == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name, host and token are required"})
		return
	}
	node := &model.Node{
		Name:        in.Name,
		Host:        in.Host,
		Port:        in.Port,
		Token:       in.Token,
		TLS:         in.TLS,
		Environment: in.Environment,
		GroupName:   in.GroupName,
		Status:      "unknown",
	}
	if err := h.nodeSvc.Create(node); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"data": node})
}

func (h *NodeHandler) Update(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	node, err := h.nodeSvc.Get(uint(id))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "node not found"})
		return
	}
	var in nodeInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if in.Name != "" {
		node.Name = in.Name
	}
	if in.Host != "" {
		node.Host = in.Host
	}
	if in.Port > 0 {
		node.Port = in.Port
	}
	if in.Token != "" {
		node.Token = in.Token
	}
	node.TLS = in.TLS
	if in.Environment != "" {
		node.Environment = in.Environment
	}
	node.GroupName = in.GroupName

	if err := h.nodeSvc.Update(node); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": node})
}

func (h *NodeHandler) Delete(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	if err := h.nodeSvc.Delete(uint(id)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

func (h *NodeHandler) CheckHealth(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	resp, err := h.nodeSvc.CheckHealth(c.Request.Context(), uint(id))
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": resp})
}

func (h *NodeHandler) Capabilities(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	caps, err := h.nodeSvc.ProbeCapabilities(c.Request.Context(), uint(id))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": caps})
}

func (h *NodeHandler) BatchCheck(c *gin.Context) {
	results := h.nodeSvc.BatchCheckHealth(c.Request.Context())
	c.JSON(http.StatusOK, gin.H{"data": results})
}

func (h *NodeHandler) GetConfig(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	cfg, err := h.nodeSvc.GetAgentConfig(c.Request.Context(), uint(id))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": cfg})
}

func (h *NodeHandler) UpdateConfig(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	var payload agent_client.AgentConfigPayload
	if err := c.ShouldBindJSON(&payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := h.nodeSvc.UpdateAgentConfig(c.Request.Context(), uint(id), &payload); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}
