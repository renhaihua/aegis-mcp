package service

import (
	"errors"
	"fmt"
	"strings"

	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/model"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	DefaultPolicyTemplateID = "standard_ops_self_heal"
	policyTemplateSeedCat   = "policy"
	policyTemplateSeedKey   = "default_template_applied"
)

// PolicyTemplate describes a prebuilt Policy-as-Code starter bundle.
type PolicyTemplate struct {
	ID          string                `json:"id"`
	Name        string                `json:"name"`
	Description string                `json:"description"`
	Recommended bool                  `json:"recommended"`
	Rules       []CreatePolicyRequest `json:"rules"`
}

func boolPtr(v bool) *bool { return &v }

var builtinPolicyTemplates = []PolicyTemplate{
	{
		ID:          "standard_ops_self_heal",
		Name:        "标准运维自修模式（推荐默认）",
		Description: "全环境只读排障工具自动放行；开发/测试环境 AI 自修交付闭环自动放行；预发及生产高危/写操作强制人工审批。",
		Recommended: true,
		Rules: []CreatePolicyRequest{
			{
				Name:            "模板：全环境只读排障自动放行",
				Priority:        500,
				ProviderPattern: "builtin_ops",
				EnvPattern:      "*",
				ToolPattern:     "*",
				RiskScope:       "read_only",
				Effect:          gateway.PolicyEffectAutoApprove,
				Enabled:         boolPtr(true),
			},
			{
				Name:            "模板：开发测试环境 AI 自修闭环放行",
				Priority:        400,
				ProviderPattern: "builtin_ops",
				EnvPattern:      "dev,test",
				ToolPattern:     "pipeline_run,pipeline_rollback,pipeline_continue,upload_file,upload_file_chunk,execute_command",
				RiskScope:       "high_risk",
				Effect:          gateway.PolicyEffectAutoApprove,
				Enabled:         boolPtr(true),
			},
			{
				Name:            "模板：预发环境高危操作人工审批",
				Priority:        300,
				ProviderPattern: "*",
				EnvPattern:      "staging",
				ToolPattern:     "*",
				RiskScope:       "high_risk",
				Effect:          gateway.PolicyEffectRequireApproval,
				Enabled:         boolPtr(true),
			},
		},
	},
	{
		ID:          "zero_trust_strict",
		Name:        "零信任保守模式",
		Description: "仅放行开发/测试环境的内置只读查询，其余操作（含生产只读与所有写操作）一律走人工审批。",
		Recommended: false,
		Rules: []CreatePolicyRequest{
			{
				Name:            "模板：开发测试只读自动放行",
				Priority:        500,
				ProviderPattern: "builtin_ops",
				EnvPattern:      "dev,test",
				ToolPattern:     "*",
				RiskScope:       "read_only",
				Effect:          gateway.PolicyEffectAutoApprove,
				Enabled:         boolPtr(true),
			},
		},
	},
	{
		ID:          "dev_sandbox_autonomy",
		Name:        "研发沙箱高自治模式",
		Description: "开发/测试环境全部工具自动放行；全环境内置只读工具自动放行；生产高危操作仍受内置底线强人批保护。",
		Recommended: false,
		Rules: []CreatePolicyRequest{
			{
				Name:            "模板：开发测试环境全工具放行",
				Priority:        500,
				ProviderPattern: "*",
				EnvPattern:      "dev,test",
				ToolPattern:     "*",
				RiskScope:       "*",
				Effect:          gateway.PolicyEffectAutoApprove,
				Enabled:         boolPtr(true),
			},
			{
				Name:            "模板：全环境只读排障自动放行",
				Priority:        450,
				ProviderPattern: "builtin_ops",
				EnvPattern:      "*",
				ToolPattern:     "*",
				RiskScope:       "read_only",
				Effect:          gateway.PolicyEffectAutoApprove,
				Enabled:         boolPtr(true),
			},
		},
	},
}

// ListTemplates returns all prebuilt Policy-as-Code starter templates.
func (s *PolicyService) ListTemplates() []PolicyTemplate {
	out := make([]PolicyTemplate, len(builtinPolicyTemplates))
	copy(out, builtinPolicyTemplates)
	return out
}

// ApplyTemplate applies one of the prebuilt policy templates in either "merge"
// (skip rules with matching names) or "replace_non_builtin" mode. Built-in
// safety rules are never modified or deleted. It returns the resulting policy
// list and the number of custom (non-builtin) rules deleted by replace mode so
// the UI/audit can show the destructive effect of the operation.
func (s *PolicyService) ApplyTemplate(templateID, mode string) ([]PolicyView, int64, error) {
	if s == nil || s.db == nil {
		return nil, 0, errors.New("policy service database not initialized")
	}
	templateID = strings.TrimSpace(templateID)
	var tpl *PolicyTemplate
	for i := range builtinPolicyTemplates {
		if builtinPolicyTemplates[i].ID == templateID {
			tpl = &builtinPolicyTemplates[i]
			break
		}
	}
	if tpl == nil {
		return nil, 0, fmt.Errorf("policy template %q not found", templateID)
	}

	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "merge"
	}
	if mode != "merge" && mode != "replace_non_builtin" {
		return nil, 0, fmt.Errorf("invalid apply mode %q (must be merge or replace_non_builtin)", mode)
	}

	rowsToCreate := make([]model.ApprovalPolicy, 0, len(tpl.Rules))
	for _, r := range tpl.Rules {
		m, err := buildPolicyModel(r.Name, r.Priority, r.ProviderPattern, r.EnvPattern, r.ToolPattern, r.RiskScope, r.CommandPrefixes, r.TimeWindow, r.Effect, r.DryRun, r.Enabled)
		if err != nil {
			return nil, 0, err
		}
		rowsToCreate = append(rowsToCreate, m)
	}

	var deletedNonBuiltin int64
	if err := s.db.Transaction(func(tx *gorm.DB) error {
		if mode == "replace_non_builtin" {
			res := tx.Where("builtin = ?", false).Delete(&model.ApprovalPolicy{})
			if res.Error != nil {
				return res.Error
			}
			deletedNonBuiltin = res.RowsAffected
		}
		existingNames := map[string]bool{}
		var existing []model.ApprovalPolicy
		if err := tx.Select("name").Find(&existing).Error; err != nil {
			return err
		}
		for _, e := range existing {
			existingNames[e.Name] = true
		}
		for _, m := range rowsToCreate {
			if mode == "merge" && existingNames[m.Name] {
				continue
			}
			if err := tx.Create(&m).Error; err != nil {
				return err
			}
			existingNames[m.Name] = true
		}
		return nil
	}); err != nil {
		return nil, 0, err
	}

	if err := s.Reload(); err != nil {
		return nil, 0, err
	}
	list, err := s.List()
	if err != nil {
		return nil, 0, err
	}
	return list, deletedNonBuiltin, nil
}

// SeedDefaultTemplateIfFirstBoot applies the recommended starter template once
// on first server startup when no custom policies exist yet. Subsequent user
// edits/deletions are preserved across restarts.
func (s *PolicyService) SeedDefaultTemplateIfFirstBoot(db *gorm.DB) error {
	if s == nil || db == nil {
		return nil
	}
	var marker model.SystemConfig
	err := db.Where("category = ? AND key = ?", policyTemplateSeedCat, policyTemplateSeedKey).First(&marker).Error
	if err == nil {
		return nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}

	var nonBuiltinCount int64
	if err := db.Model(&model.ApprovalPolicy{}).Where("builtin = ?", false).Count(&nonBuiltinCount).Error; err != nil {
		return err
	}
	if nonBuiltinCount == 0 {
		if _, _, err := s.ApplyTemplate(DefaultPolicyTemplateID, "merge"); err != nil {
			return err
		}
	}

	return db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "category"}, {Name: "key"}},
		DoNothing: true,
	}).Create(&model.SystemConfig{
		Category: policyTemplateSeedCat,
		Key:      policyTemplateSeedKey,
		Value:    DefaultPolicyTemplateID,
	}).Error
}
