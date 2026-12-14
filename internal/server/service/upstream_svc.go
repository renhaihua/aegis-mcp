package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/im"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"

	"gorm.io/gorm"
)

var (
	ErrUpstreamServerNotFound  = errors.New("upstream mcp server not found")
	ErrUpstreamToolNotFound    = errors.New("upstream mcp tool not found")
	ErrUpstreamToolPinConflict = errors.New("upstream tool definition has changed since last load; refresh and review again")
	ErrUpstreamToolNotApproved = errors.New("cannot enable tool until its definition pin is approved")
)

type CreateUpstreamRequest struct {
	Name        string            `json:"name"`
	Transport   string            `json:"transport"` // streamable_http | sse
	Endpoint    string            `json:"endpoint"`
	Headers     map[string]string `json:"headers"`
	Environment string            `json:"environment"`
	PinMode     string            `json:"pin_mode"` // tofu | strict
	Enabled     *bool             `json:"enabled"`
}

type UpstreamServerView struct {
	model.UpstreamMCPServer
	HasHeaders bool `json:"has_headers"`
	ToolCount  int  `json:"tool_count"`
}

// UpstreamService manages external MCP servers with AES-256-GCM encrypted headers,
// dynamic tool sync, definition hash pinning, and drift inspection.
type UpstreamService struct {
	db          *gorm.DB
	gw          *gateway.Gateway
	encSecret   string
	client      *gateway.UpstreamMCPClient
	auditWriter *audit.AsyncWriter[model.AuditLog]
	settingsSvc *SettingsService

	lockMu      sync.Mutex
	serverLocks map[uint]*sync.Mutex
}

func NewUpstreamService(db *gorm.DB, gw *gateway.Gateway, encSecret string) *UpstreamService {
	return &UpstreamService{
		db:          db,
		gw:          gw,
		encSecret:   encSecret,
		client:      gateway.NewUpstreamMCPClient(),
		serverLocks: make(map[uint]*sync.Mutex),
	}
}

// SetAuditWriter attaches an async audit writer for drift & pin review audit events.
func (s *UpstreamService) SetAuditWriter(w *audit.AsyncWriter[model.AuditLog]) {
	s.auditWriter = w
}

// SetSettingsService attaches runtime settings for IM drift alert notifications.
func (s *UpstreamService) SetSettingsService(settingsSvc *SettingsService) {
	s.settingsSvc = settingsSvc
}

func (s *UpstreamService) lockServer(id uint) *sync.Mutex {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	if s.serverLocks == nil {
		s.serverLocks = make(map[uint]*sync.Mutex)
	}
	mu, ok := s.serverLocks[id]
	if !ok {
		mu = &sync.Mutex{}
		s.serverLocks[id] = mu
	}
	return mu
}

func validateUpstreamName(name string) error {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "builtin_ops", "aegis_core", "gateway":
		return fmt.Errorf("upstream name %q is reserved", name)
	}
	if strings.Contains(name, "__") {
		return errors.New("upstream name cannot contain '__'")
	}
	return nil
}

func normalizePinMode(raw string, allowEmpty bool) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		if allowEmpty {
			return "", nil
		}
		return "tofu", nil
	}
	if mode != "tofu" && mode != "strict" {
		return "", errors.New("pin_mode must be 'tofu' or 'strict'")
	}
	return mode, nil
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
	if err := validateUpstreamName(name); err != nil {
		return nil, err
	}
	if err := security.ValidateOutboundURL(endpoint, security.DefaultOutboundPolicy()); err != nil {
		return nil, err
	}
	pinMode, err := normalizePinMode(req.PinMode, false)
	if err != nil {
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
		PinMode:     pinMode,
		Enabled:     enabled,
		Status:      "unknown",
	}
	if err := s.db.Create(&row).Error; err != nil {
		return nil, err
	}
	if !enabled {
		if err := s.db.Model(&row).Update("enabled", false).Error; err != nil {
			return nil, err
		}
		row.Enabled = false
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
		if err := validateUpstreamName(v); err != nil {
			return nil, err
		}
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
	if mode, err := normalizePinMode(req.PinMode, true); err != nil {
		return nil, err
	} else if mode != "" {
		row.PinMode = mode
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

// SyncTools discovers tools from the upstream MCP server, performs fingerprint pinning
// and poisoning scans via in-place Upsert (keeping tool IDs stable), freezes drifted
// tools, and updates the Gateway registration when effective tools change.
func (s *UpstreamService) SyncTools(ctx context.Context, id uint) ([]model.UpstreamMCPTool, error) {
	mu := s.lockServer(id)
	mu.Lock()
	defer mu.Unlock()

	var srv model.UpstreamMCPServer
	if err := s.db.First(&srv, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrUpstreamServerNotFound
		}
		return nil, err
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

	var existing []model.UpstreamMCPTool
	if err := s.db.Where("server_id = ?", srv.ID).Find(&existing).Error; err != nil {
		return nil, err
	}
	prevByName := make(map[string]model.UpstreamMCPTool, len(existing))
	for _, e := range existing {
		prevByName[e.FullName] = e
	}

	pinMode := strings.ToLower(strings.TrimSpace(srv.PinMode))
	if pinMode == "" {
		pinMode = "tofu"
	}

	synced := make([]model.UpstreamMCPTool, 0, len(defs))
	seenNames := make(map[string]struct{}, len(defs))
	var newlyDrifted []model.UpstreamMCPTool
	regChanged := false

	txErr := s.db.Transaction(func(tx *gorm.DB) error {
		for _, d := range defs {
			fullName := fmt.Sprintf("%s__%s", srv.Name, d.OriginalName)
			seenNames[fullName] = struct{}{}

			newHash := gateway.ComputeToolFingerprint(d.OriginalName, d.Description, d.SchemaJSON)
			riskLevel, reasons := gateway.ScanToolPoisoning(d.Description, d.SchemaJSON)
			reasonsJSON := marshalReasonsJSON(reasons)

			prev, exists := prevByName[fullName]
			if !exists {
				// Case A: Newly discovered tool
				row := model.UpstreamMCPTool{
					ServerID:          srv.ID,
					FullName:          fullName,
					Original:          d.OriginalName,
					Description:       d.Description,
					SchemaJSON:        d.SchemaJSON,
					HighRisk:          true,
					CurrentHash:       newHash,
					PoisonRiskLevel:   riskLevel,
					PoisonReasonsJSON: reasonsJSON,
				}
				wantEnabled := pinMode == "tofu" && riskLevel != "high"
				if wantEnabled {
					row.PinnedHash = newHash
					row.PinStatus = "approved"
					row.Enabled = true
				} else {
					row.PinnedHash = ""
					row.PinStatus = "pending_review"
					row.PendingDescription = d.Description
					row.PendingSchemaJSON = d.SchemaJSON
					row.Enabled = false
				}
				if err := tx.Create(&row).Error; err != nil {
					return err
				}
				// GORM overwrites zero-value false with gorm:"default:true" on Create,
				// so force the DB column and struct field back to false explicitly.
				if !wantEnabled {
					if err := tx.Model(&row).Update("enabled", false).Error; err != nil {
						return err
					}
					row.Enabled = false
				}
				synced = append(synced, row)
				regChanged = true
				continue
			}

			// Existing tool: evaluate pin state machine in-place to keep primary ID stable.
			switch {
			case prev.PinStatus == "approved" && prev.PinnedHash != "" && prev.PinnedHash == newHash:
				// Case B: Approved & fingerprint matches
				dirty := false
				if prev.Original != d.OriginalName {
					prev.Original = d.OriginalName
					dirty = true
				}
				if prev.CurrentHash != newHash {
					prev.CurrentHash = newHash
					dirty = true
				}
				if prev.PendingDescription != "" || prev.PendingSchemaJSON != "" {
					prev.PendingDescription = ""
					prev.PendingSchemaJSON = ""
					dirty = true
				}
				if prev.PoisonRiskLevel != riskLevel || prev.PoisonReasonsJSON != reasonsJSON {
					prev.PoisonRiskLevel = riskLevel
					prev.PoisonReasonsJSON = reasonsJSON
					dirty = true
				}
				if dirty {
					if err := tx.Save(&prev).Error; err != nil {
						return err
					}
				}
				synced = append(synced, prev)

			case prev.PinnedHash != "" && prev.PinnedHash != newHash:
				// Case C: Rug Pull / Definition drift! Preserve old Description, SchemaJSON, PinnedHash.
				alertNeeded := prev.PinStatus != "drifted" || prev.CurrentHash != newHash
				prev.Original = d.OriginalName
				prev.CurrentHash = newHash
				prev.PendingDescription = d.Description
				prev.PendingSchemaJSON = d.SchemaJSON
				prev.PinStatus = "drifted"
				prev.Enabled = false
				prev.PoisonRiskLevel = riskLevel
				prev.PoisonReasonsJSON = reasonsJSON
				if err := tx.Save(&prev).Error; err != nil {
					return err
				}
				synced = append(synced, prev)
				regChanged = true
				if alertNeeded {
					newlyDrifted = append(newlyDrifted, prev)
				}

			case prev.PinStatus == "drifted" && prev.PinnedHash == newHash:
				// Upstream reverted to pinned hash while drifted; keep frozen & preserve Pending* forensics.
				dirty := false
				if prev.Enabled {
					prev.Enabled = false
					dirty = true
					regChanged = true
				}
				if prev.CurrentHash != newHash {
					prev.CurrentHash = newHash
					dirty = true
				}
				if prev.PoisonRiskLevel != riskLevel || prev.PoisonReasonsJSON != reasonsJSON {
					prev.PoisonRiskLevel = riskLevel
					prev.PoisonReasonsJSON = reasonsJSON
					dirty = true
				}
				if dirty {
					if err := tx.Save(&prev).Error; err != nil {
						return err
					}
				}
				synced = append(synced, prev)

			default:
				// Case D: pending_review, blocked, or unpinned legacy non-approved row.
				status := prev.PinStatus
				if status == "" {
					status = "pending_review"
				}
				dirty := false
				if prev.Original != d.OriginalName {
					prev.Original = d.OriginalName
					dirty = true
				}
				if prev.PinStatus != status {
					prev.PinStatus = status
					dirty = true
				}
				if prev.Enabled {
					prev.Enabled = false
					dirty = true
					regChanged = true
				}
				if prev.CurrentHash != newHash || prev.PendingDescription != d.Description || prev.PendingSchemaJSON != d.SchemaJSON {
					prev.CurrentHash = newHash
					prev.PendingDescription = d.Description
					prev.PendingSchemaJSON = d.SchemaJSON
					dirty = true
				}
				if prev.PoisonRiskLevel != riskLevel || prev.PoisonReasonsJSON != reasonsJSON {
					prev.PoisonRiskLevel = riskLevel
					prev.PoisonReasonsJSON = reasonsJSON
					dirty = true
				}
				if dirty {
					if err := tx.Save(&prev).Error; err != nil {
						return err
					}
				}
				synced = append(synced, prev)
			}
		}

		// Delete tools no longer reported by upstream.
		for _, old := range existing {
			if _, ok := seenNames[old.FullName]; !ok {
				if err := tx.Delete(&model.UpstreamMCPTool{}, old.ID).Error; err != nil {
					return err
				}
				regChanged = true
			}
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
		if regChanged || !s.isProviderRegistered(srv.Name) {
			s.gw.RegisterProvider(gateway.NewUpstreamProxyProvider(srv, headers, synced))
		}
	}

	if len(newlyDrifted) > 0 {
		s.recordDriftAudits(srv, newlyDrifted)
		s.notifyIMDriftAsync(srv, newlyDrifted)
	}

	return synced, nil
}

func (s *UpstreamService) isProviderRegistered(name string) bool {
	if s.gw == nil {
		return false
	}
	for _, p := range s.gw.ListProviders() {
		if p == name {
			return true
		}
	}
	return false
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

func (s *UpstreamService) UpdateTool(toolID uint, enabled, highRisk *bool, actorName string, actorID uint) (*model.UpstreamMCPTool, error) {
	var t model.UpstreamMCPTool
	if err := s.db.First(&t, toolID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrUpstreamToolNotFound
		}
		return nil, err
	}
	if enabled != nil {
		if *enabled && (t.PinStatus != "approved" || strings.TrimSpace(t.PinnedHash) == "") {
			return nil, ErrUpstreamToolNotApproved
		}
		t.Enabled = *enabled
	}
	riskChanged := false
	oldRisk := t.HighRisk
	if highRisk != nil && t.HighRisk != *highRisk {
		t.HighRisk = *highRisk
		riskChanged = true
	}
	if err := s.db.Save(&t).Error; err != nil {
		return nil, err
	}
	if riskChanged {
		decision := "risk_upgraded"
		if !t.HighRisk {
			decision = "risk_downgraded"
		}
		srvName := s.lookupServerName(t.ServerID)
		s.enqueueAudit(model.AuditLog{
			TraceID:   audit.NewTraceID(),
			Kind:      "upstream_mcp",
			ActorType: "user",
			ActorID:   actorID,
			ActorName: actorName,
			Provider:  srvName,
			Action:    "tool_risk_update",
			Decision:  decision,
			Status:    "success",
			RequestJSON: mustJSON(map[string]any{
				"tool_id":       t.ID,
				"full_name":     t.FullName,
				"old_high_risk": oldRisk,
				"new_high_risk": t.HighRisk,
			}),
			CreatedAt: time.Now(),
		})
	}
	s.RefreshRegistration(t.ServerID)
	return &t, nil
}

// ApproveToolPin promotes pending metadata (for drifted/pending_review/unpinned tools),
// verifies expectedHash to prevent TOCTOU approval of stale diffs, recomputes and pins
// the canonical fingerprint, enables the tool, hot-reloads the Gateway, and audits.
func (s *UpstreamService) ApproveToolPin(_ context.Context, toolID uint, reviewerID uint, reviewerName, expectedHash string) (*model.UpstreamMCPTool, error) {
	var t model.UpstreamMCPTool
	if err := s.db.First(&t, toolID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrUpstreamToolNotFound
		}
		return nil, err
	}
	if exp := strings.TrimSpace(expectedHash); exp != "" && exp != t.CurrentHash {
		return nil, ErrUpstreamToolPinConflict
	}

	if t.PinStatus == "drifted" || t.PinStatus == "pending_review" || t.CurrentHash != t.PinnedHash || strings.TrimSpace(t.PinnedHash) == "" {
		t.Description = t.PendingDescription
		t.SchemaJSON = t.PendingSchemaJSON
	}

	hash := gateway.ComputeToolFingerprint(t.Original, t.Description, t.SchemaJSON)
	riskLevel, reasons := gateway.ScanToolPoisoning(t.Description, t.SchemaJSON)
	now := time.Now()
	t.PinnedHash = hash
	t.CurrentHash = hash
	t.PinStatus = "approved"
	t.Enabled = true
	t.PendingDescription = ""
	t.PendingSchemaJSON = ""
	t.PoisonRiskLevel = riskLevel
	t.PoisonReasonsJSON = marshalReasonsJSON(reasons)
	t.ApprovedBy = reviewerID
	t.ApprovedAt = &now

	if err := s.db.Save(&t).Error; err != nil {
		return nil, err
	}
	s.RefreshRegistration(t.ServerID)

	srvName := s.lookupServerName(t.ServerID)
	s.enqueueAudit(model.AuditLog{
		TraceID:   audit.NewTraceID(),
		Kind:      "upstream_mcp",
		ActorType: "user",
		ActorID:   reviewerID,
		ActorName: reviewerName,
		Provider:  srvName,
		Action:    "tool_pin_approve",
		Decision:  "pin_approved",
		Status:    "success",
		RequestJSON: mustJSON(map[string]any{
			"tool_id":           t.ID,
			"full_name":         t.FullName,
			"pinned_hash":       t.PinnedHash,
			"poison_risk_level": t.PoisonRiskLevel,
		}),
		CreatedAt: now,
	})
	return &t, nil
}

// RejectToolPin marks an upstream tool as blocked, disables it, removes it from
// the Gateway, and records an audit event.
func (s *UpstreamService) RejectToolPin(_ context.Context, toolID uint, reviewerID uint, reviewerName, note string) (*model.UpstreamMCPTool, error) {
	var t model.UpstreamMCPTool
	if err := s.db.First(&t, toolID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrUpstreamToolNotFound
		}
		return nil, err
	}
	now := time.Now()
	t.PinStatus = "blocked"
	t.Enabled = false
	t.ApprovedBy = reviewerID
	t.ApprovedAt = &now

	if err := s.db.Save(&t).Error; err != nil {
		return nil, err
	}
	s.RefreshRegistration(t.ServerID)

	srvName := s.lookupServerName(t.ServerID)
	s.enqueueAudit(model.AuditLog{
		TraceID:   audit.NewTraceID(),
		Kind:      "upstream_mcp",
		ActorType: "user",
		ActorID:   reviewerID,
		ActorName: reviewerName,
		Provider:  srvName,
		Action:    "tool_pin_reject",
		Decision:  "pin_rejected",
		Status:    "success",
		RequestJSON: mustJSON(map[string]any{
			"tool_id":      t.ID,
			"full_name":    t.FullName,
			"current_hash": t.CurrentHash,
			"note":         strings.TrimSpace(note),
		}),
		CreatedAt: now,
	})
	return &t, nil
}

// BackfillToolPins idempotently computes PinnedHash/CurrentHash and PoisonRiskLevel
// for legacy upstream_mcp_tools rows created prior to hash pinning. It never disables
// already-running legacy tools.
func (s *UpstreamService) BackfillToolPins() error {
	var rows []model.UpstreamMCPTool
	if err := s.db.Where("pinned_hash = ? AND (pin_status = ? OR pin_status = ?)", "", "approved", "").Find(&rows).Error; err != nil {
		return err
	}
	for i := range rows {
		r := &rows[i]
		hash := gateway.ComputeToolFingerprint(r.Original, r.Description, r.SchemaJSON)
		riskLevel, reasons := gateway.ScanToolPoisoning(r.Description, r.SchemaJSON)
		r.PinnedHash = hash
		r.CurrentHash = hash
		r.PinStatus = "approved"
		r.PoisonRiskLevel = riskLevel
		r.PoisonReasonsJSON = marshalReasonsJSON(reasons)
		if err := s.db.Save(r).Error; err != nil {
			return err
		}
	}
	return nil
}

// RunDriftCheckOnce inspects every enabled upstream MCP server once for definition drift.
func (s *UpstreamService) RunDriftCheckOnce(ctx context.Context) {
	var servers []model.UpstreamMCPServer
	if err := s.db.Where("enabled = ?", true).Find(&servers).Error; err != nil {
		log.Printf("[upstream-drift] list servers failed: %v", err)
		return
	}
	for _, srv := range servers {
		if ctx.Err() != nil {
			return
		}
		checkCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, err := s.SyncTools(checkCtx, srv.ID)
		cancel()
		if err != nil {
			log.Printf("[upstream-drift] inspect %q failed (pin state preserved): %v", srv.Name, err)
		}
	}
}

// StartDriftWatcher launches a background worker that periodically inspects enabled
// upstream MCP servers for tool definition drift (Rug Pull).
func (s *UpstreamService) StartDriftWatcher(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.RunDriftCheckOnce(ctx)
			}
		}
	}()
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

// RegisterAllEnabled backfills legacy tool pins and registers all enabled upstream servers on the Gateway at startup.
func (s *UpstreamService) RegisterAllEnabled() {
	if err := s.BackfillToolPins(); err != nil {
		log.Printf("[upstream-pin] backfill warning: %v", err)
	}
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

func (s *UpstreamService) lookupServerName(serverID uint) string {
	var srv model.UpstreamMCPServer
	if err := s.db.Select("name").First(&srv, serverID).Error; err == nil {
		return srv.Name
	}
	return fmt.Sprintf("upstream#%d", serverID)
}

func (s *UpstreamService) enqueueAudit(entry model.AuditLog) {
	if s.auditWriter != nil {
		s.auditWriter.Enqueue(entry)
		return
	}
	_ = s.db.Create(&entry).Error
}

func (s *UpstreamService) recordDriftAudits(srv model.UpstreamMCPServer, drifted []model.UpstreamMCPTool) {
	now := time.Now()
	for _, t := range drifted {
		s.enqueueAudit(model.AuditLog{
			TraceID:   audit.NewTraceID(),
			Kind:      "upstream_mcp",
			ActorType: "system",
			ActorName: "drift_watcher",
			Provider:  srv.Name,
			Action:    "tool_pin_drift",
			Decision:  "drifted",
			Status:    "error",
			RequestJSON: mustJSON(map[string]any{
				"tool_id":             t.ID,
				"full_name":           t.FullName,
				"pinned_hash":         t.PinnedHash,
				"current_hash":        t.CurrentHash,
				"poison_risk_level":   t.PoisonRiskLevel,
				"poison_reasons_json": t.PoisonReasonsJSON,
			}),
			ErrorMessage: fmt.Sprintf("upstream tool %q definition drifted from pinned hash %s to %s; tool frozen", t.FullName, shortHash(t.PinnedHash), shortHash(t.CurrentHash)),
			CreatedAt:    now,
		})
	}
}

func (s *UpstreamService) notifyIMDriftAsync(srv model.UpstreamMCPServer, drifted []model.UpstreamMCPTool) {
	adapters := activeIMAdaptersForSettings(s.settingsSvc)
	if len(adapters) == 0 || len(drifted) == 0 {
		return
	}
	consoleURL := ""
	if s.settingsSvc != nil {
		if cfg, err := s.settingsSvc.Load(); err == nil {
			consoleURL = s.settingsSvc.ResolveConsoleURL(cfg)
		} else {
			consoleURL = s.settingsSvc.ResolveConsoleURL(nil)
		}
	}

	severity := "warning"
	toolNames := make([]string, 0, len(drifted))
	for _, t := range drifted {
		toolNames = append(toolNames, t.FullName)
		if t.PoisonRiskLevel == "high" {
			severity = "high"
		}
	}
	alert := im.AlertMessage{
		Title:       fmt.Sprintf("上游 MCP 工具定义漂移告警 (%s)", srv.Name),
		Severity:    severity,
		Provider:    srv.Name,
		Environment: srv.Environment,
		ToolName:    strings.Join(toolNames, ", "),
		Summary:     fmt.Sprintf("检测到 %d 个上游工具指纹变更并已自动冻结下线", len(drifted)),
		Detail:      fmt.Sprintf("首次变更工具 %s（旧指纹 %s -> 新指纹 %s），请管理员核对 Diff 后决定重新钉扎或封禁。", drifted[0].FullName, shortHash(drifted[0].PinnedHash), shortHash(drifted[0].CurrentHash)),
		ConsoleURL:  consoleURL,
		OccurredAt:  time.Now(),
	}
	for _, ad := range adapters {
		adapter := ad
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if _, err := adapter.SendAlert(ctx, alert); err != nil {
				log.Printf("[upstream-im] send %s drift alert for %q failed: %v", adapter.ChannelName(), srv.Name, err)
			}
		}()
	}
}

func marshalReasonsJSON(reasons []string) string {
	if len(reasons) == 0 {
		return ""
	}
	raw, _ := json.Marshal(reasons)
	return string(raw)
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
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
