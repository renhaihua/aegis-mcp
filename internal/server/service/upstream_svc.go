package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"

	"gorm.io/gorm"
)

var (
	ErrUpstreamServerNotFound = errors.New("upstream mcp server not found")
	ErrUpstreamToolNotFound   = errors.New("upstream mcp tool not found")
)

type CreateUpstreamRequest struct {
	Name        string            `json:"name"`
	Transport   string            `json:"transport"` // streamable_http | sse
	Endpoint    string            `json:"endpoint"`
	Headers     map[string]string `json:"headers"`
	Environment string            `json:"environment"`
	Enabled     *bool             `json:"enabled"`
}

type UpstreamServerView struct {
	model.UpstreamMCPServer
	HasHeaders bool `json:"has_headers"`
	ToolCount  int  `json:"tool_count"`
}

// UpstreamService manages external MCP servers with AES-256-GCM encrypted headers and dynamic tool sync.
type UpstreamService struct {
	db        *gorm.DB
	gw        *gateway.Gateway
	encSecret string
	client    *gateway.UpstreamMCPClient
}

func NewUpstreamService(db *gorm.DB, gw *gateway.Gateway, encSecret string) *UpstreamService {
	return &UpstreamService{
		db:        db,
		gw:        gw,
		encSecret: encSecret,
		client:    gateway.NewUpstreamMCPClient(),
	}
}

func (s *UpstreamService) List() ([]UpstreamServerView, error) {
	var rows []model.UpstreamMCPServer
	if err := s.db.Order("id DESC").Find(&rows).Error; err != nil {
		return nil, err
	}
	// One grouped count instead of a COUNT query per server (avoids N+1).
	type toolCount struct {
		ServerID uint
		Total    int64
	}
	var counts []toolCount
	if err := s.db.Model(&model.UpstreamMCPTool{}).
		Select("server_id, COUNT(*) AS total").
		Group("server_id").
		Scan(&counts).Error; err != nil {
		return nil, err
	}
	countByServer := make(map[uint]int64, len(counts))
	for _, c := range counts {
		countByServer[c.ServerID] = c.Total
	}
	out := make([]UpstreamServerView, 0, len(rows))
	for _, r := range rows {
		out = append(out, UpstreamServerView{
			UpstreamMCPServer: r,
			HasHeaders:        strings.TrimSpace(r.HeadersJSON) != "",
			ToolCount:         int(countByServer[r.ID]),
		})
	}
	return out, nil
}

func (s *UpstreamService) Create(req CreateUpstreamRequest) (*UpstreamServerView, error) {
	name := strings.TrimSpace(req.Name)
	endpoint := strings.TrimSpace(req.Endpoint)
	if name == "" || endpoint == "" {
		return nil, errors.New("name and endpoint are required")
	}
	if err := security.ValidateOutboundURL(endpoint, security.DefaultOutboundPolicy()); err != nil {
		return nil, err
	}
	transport := strings.TrimSpace(req.Transport)
	if transport == "" {
		transport = "streamable_http"
	}
	env := strings.TrimSpace(req.Environment)
	if env == "" {
		env = "dev"
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	encHeaders, err := s.encryptHeaders(req.Headers)
	if err != nil {
		return nil, err
	}

	row := model.UpstreamMCPServer{
		Name:        name,
		Transport:   transport,
		Endpoint:    endpoint,
		HeadersJSON: encHeaders,
		Environment: env,
		Enabled:     enabled,
		Status:      "unknown",
	}
	if err := s.db.Create(&row).Error; err != nil {
		return nil, err
	}
	return &UpstreamServerView{
		UpstreamMCPServer: row,
		HasHeaders:        encHeaders != "",
	}, nil
}

func (s *UpstreamService) Update(id uint, req CreateUpstreamRequest) (*UpstreamServerView, error) {
	var row model.UpstreamMCPServer
	if err := s.db.First(&row, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrUpstreamServerNotFound
		}
		return nil, err
	}
	if v := strings.TrimSpace(req.Name); v != "" {
		row.Name = v
	}
	if v := strings.TrimSpace(req.Transport); v != "" {
		row.Transport = v
	}
	if v := strings.TrimSpace(req.Endpoint); v != "" {
		if err := security.ValidateOutboundURL(v, security.DefaultOutboundPolicy()); err != nil {
			return nil, err
		}
		row.Endpoint = v
	}
	if v := strings.TrimSpace(req.Environment); v != "" {
		row.Environment = v
	}
	if req.Enabled != nil {
		row.Enabled = *req.Enabled
	}
	if len(req.Headers) > 0 {
		enc, err := s.encryptHeaders(req.Headers)
		if err != nil {
			return nil, err
		}
		row.HeadersJSON = enc
	}
	if err := s.db.Save(&row).Error; err != nil {
		return nil, err
	}
	var count int64
	s.db.Model(&model.UpstreamMCPTool{}).Where("server_id = ?", row.ID).Count(&count)
	return &UpstreamServerView{
		UpstreamMCPServer: row,
		HasHeaders:        strings.TrimSpace(row.HeadersJSON) != "",
		ToolCount:         int(count),
	}, nil
}

func (s *UpstreamService) Delete(id uint) error {
	var srv model.UpstreamMCPServer
	if err := s.db.First(&srv, id).Error; err == nil && s.gw != nil {
		s.gw.UnregisterProvider(srv.Name)
	}
	s.db.Where("server_id = ?", id).Delete(&model.UpstreamMCPTool{})
	res := s.db.Delete(&model.UpstreamMCPServer{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrUpstreamServerNotFound
	}
	return nil
}

// TestConnection probes the upstream server via tools/list without mutating cached tools.
func (s *UpstreamService) TestConnection(ctx context.Context, id uint) (map[string]any, error) {
	var srv model.UpstreamMCPServer
	if err := s.db.First(&srv, id).Error; err != nil {
		return nil, ErrUpstreamServerNotFound
	}
	headers, err := s.decryptHeaders(srv.HeadersJSON)
	if err != nil {
		return nil, err
	}
	tools, err := s.client.DiscoverTools(ctx, srv.Endpoint, headers)
	if err != nil {
		srv.Status = "offline"
		_ = s.db.Save(&srv).Error
		return nil, err
	}
	srv.Status = "online"
	_ = s.db.Save(&srv).Error
	return map[string]any{
		"status":           "online",
		"discovered_tools": len(tools),
	}, nil
}

// SyncTools discovers tools from the upstream MCP server, caches them with <server>__<tool> names,
// and hot-registers the provider on the Gateway.
func (s *UpstreamService) SyncTools(ctx context.Context, id uint) ([]model.UpstreamMCPTool, error) {
	var srv model.UpstreamMCPServer
	if err := s.db.First(&srv, id).Error; err != nil {
		return nil, ErrUpstreamServerNotFound
	}
	headers, err := s.decryptHeaders(srv.HeadersJSON)
	if err != nil {
		return nil, err
	}
	defs, err := s.client.DiscoverTools(ctx, srv.Endpoint, headers)
	if err != nil {
		srv.Status = "offline"
		_ = s.db.Save(&srv).Error
		return nil, err
	}

	// Preserve existing Enabled/HighRisk flags by FullName.
	var existing []model.UpstreamMCPTool
	_ = s.db.Where("server_id = ?", srv.ID).Find(&existing).Error
	prevByName := make(map[string]model.UpstreamMCPTool, len(existing))
	for _, e := range existing {
		prevByName[e.FullName] = e
	}

	// Replace the tool snapshot atomically: without a transaction a failed
	// insert would leave the server with a partially synced tool list.
	synced := make([]model.UpstreamMCPTool, 0, len(defs))
	txErr := s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("server_id = ?", srv.ID).Delete(&model.UpstreamMCPTool{}).Error; err != nil {
			return err
		}
		for _, d := range defs {
			fullName := fmt.Sprintf("%s__%s", srv.Name, d.OriginalName)
			enabled := true
			highRisk := true
			if prev, ok := prevByName[fullName]; ok {
				enabled = prev.Enabled
				highRisk = prev.HighRisk
			}
			row := model.UpstreamMCPTool{
				ServerID:    srv.ID,
				FullName:    fullName,
				Original:    d.OriginalName,
				Description: d.Description,
				SchemaJSON:  d.SchemaJSON,
				HighRisk:    highRisk,
				Enabled:     enabled,
			}
			if err := tx.Create(&row).Error; err != nil {
				return err
			}
			synced = append(synced, row)
		}
		now := time.Now()
		srv.Status = "online"
		srv.LastSyncAt = &now
		return tx.Save(&srv).Error
	})
	if txErr != nil {
		return nil, txErr
	}

	if s.gw != nil && srv.Enabled {
		s.gw.RegisterProvider(gateway.NewUpstreamProxyProvider(srv, headers, synced))
	}
	return synced, nil
}

func (s *UpstreamService) ListTools(serverID uint) ([]model.UpstreamMCPTool, error) {
	var items []model.UpstreamMCPTool
	q := s.db.Model(&model.UpstreamMCPTool{})
	if serverID > 0 {
		q = q.Where("server_id = ?", serverID)
	}
	if err := q.Order("full_name ASC").Find(&items).Error; err != nil {
		return nil, err
	}
	return items, nil
}

func (s *UpstreamService) UpdateTool(toolID uint, enabled, highRisk *bool) (*model.UpstreamMCPTool, error) {
	var t model.UpstreamMCPTool
	if err := s.db.First(&t, toolID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrUpstreamToolNotFound
		}
		return nil, err
	}
	if enabled != nil {
		t.Enabled = *enabled
	}
	if highRisk != nil {
		t.HighRisk = *highRisk
	}
	if err := s.db.Save(&t).Error; err != nil {
		return nil, err
	}
	s.RefreshRegistration(t.ServerID)
	return &t, nil
}

// RefreshRegistration re-reads a server and its tool switches from the DB and
// replaces the provider's exposed MCP tools. Disabled servers are unregistered.
func (s *UpstreamService) RefreshRegistration(serverID uint) {
	if s.gw == nil {
		return
	}
	var srv model.UpstreamMCPServer
	if err := s.db.First(&srv, serverID).Error; err != nil {
		return
	}
	if !srv.Enabled {
		s.gw.UnregisterProvider(srv.Name)
		return
	}
	headers, err := s.decryptHeaders(srv.HeadersJSON)
	if err != nil {
		s.gw.UnregisterProvider(srv.Name)
		return
	}
	var tools []model.UpstreamMCPTool
	if err := s.db.Where("server_id = ?", srv.ID).Find(&tools).Error; err != nil {
		return
	}
	s.gw.RegisterProvider(gateway.NewUpstreamProxyProvider(srv, headers, tools))
}

// RegisterAllEnabled loads all enabled upstream servers and registers them on the Gateway at startup.
func (s *UpstreamService) RegisterAllEnabled() {
	if s.gw == nil {
		return
	}
	var servers []model.UpstreamMCPServer
	if err := s.db.Where("enabled = ?", true).Find(&servers).Error; err != nil {
		return
	}
	for _, srv := range servers {
		headers, err := s.decryptHeaders(srv.HeadersJSON)
		if err != nil {
			continue
		}
		var tools []model.UpstreamMCPTool
		_ = s.db.Where("server_id = ?", srv.ID).Find(&tools).Error
		s.gw.RegisterProvider(gateway.NewUpstreamProxyProvider(srv, headers, tools))
	}
}

func (s *UpstreamService) encryptHeaders(headers map[string]string) (string, error) {
	if len(headers) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(headers)
	if err != nil {
		return "", err
	}
	kr, err := security.DefaultKeyRing()
	if err != nil {
		return "", err
	}
	return kr.EncryptSecret(string(raw))
}

func (s *UpstreamService) decryptHeaders(enc string) (map[string]string, error) {
	if strings.TrimSpace(enc) == "" {
		return map[string]string{}, nil
	}
	kr, err := security.DefaultKeyRing()
	if err != nil {
		return nil, err
	}
	plain, err := kr.DecryptSecret(enc)
	if err != nil {
		return nil, err
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(plain), &out); err != nil {
		return nil, err
	}
	return out, nil
}
