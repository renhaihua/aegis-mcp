package service

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"aegis-mcp/internal/model"

	"gorm.io/gorm"
)

var (
	ErrArtifactNotFound    = errors.New("artifact version not found")
	ErrArtifactSHA256Check = errors.New("artifact SHA256 verification failed")
)

// ArtifactService archives built artifacts with SHA256 digests and enforces retention pruning.
type ArtifactService struct {
	db         *gorm.DB
	archiveDir string
}

func NewArtifactService(db *gorm.DB, archiveDir string) *ArtifactService {
	if archiveDir == "" {
		archiveDir = filepath.Join("data", "artifacts")
	}
	return &ArtifactService{
		db:         db,
		archiveDir: archiveDir,
	}
}

// Archive stores raw artifact bytes on disk, records SHA256 & metadata, and prunes versions beyond retention.
func (s *ArtifactService) Archive(pipelineID, historyID uint, commitSHA, filename string, data []byte, retention int) (*model.ArtifactVersion, error) {
	if retention <= 0 {
		retention = 5
	}
	if filename == "" {
		filename = "artifact.bin"
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])

	dir := filepath.Join(s.archiveDir, fmt.Sprintf("pipeline-%d", pipelineID))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create archive dir: %w", err)
	}
	base := filepath.Base(filename)
	archiveName := fmt.Sprintf("h%d_%s_%s", historyID, time.Now().UTC().Format("20060102150405"), base)
	archivePath := filepath.Join(dir, archiveName)
	if err := os.WriteFile(archivePath, data, 0o600); err != nil {
		return nil, fmt.Errorf("write archive file: %w", err)
	}

	ver := &model.ArtifactVersion{
		PipelineID:   pipelineID,
		HistoryID:    historyID,
		CommitSHA:    commitSHA,
		SHA256:       digest,
		SizeBytes:    int64(len(data)),
		ArtifactName: base,
		ArchivePath:  archivePath,
	}
	if err := s.db.Create(ver).Error; err != nil {
		_ = os.Remove(archivePath)
		return nil, err
	}

	// Prune old versions exceeding retention.
	_ = s.pruneOld(pipelineID, retention)
	return ver, nil
}

// ListByPipeline returns archived versions for a pipeline ordered newest first.
func (s *ArtifactService) ListByPipeline(pipelineID uint) ([]model.ArtifactVersion, error) {
	var items []model.ArtifactVersion
	if err := s.db.Where("pipeline_id = ?", pipelineID).Order("id DESC").Find(&items).Error; err != nil {
		return nil, err
	}
	return items, nil
}

// LatestByPipeline returns the most recent archived version for a pipeline.
func (s *ArtifactService) LatestByPipeline(pipelineID uint) (*model.ArtifactVersion, error) {
	var ver model.ArtifactVersion
	if err := s.db.Where("pipeline_id = ?", pipelineID).Order("id DESC").First(&ver).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrArtifactNotFound
		}
		return nil, err
	}
	return &ver, nil
}

// VerifyAndRead loads the archived artifact bytes and strictly verifies SHA256 before rollback.
func (s *ArtifactService) VerifyAndRead(artifactID uint) (*model.ArtifactVersion, []byte, error) {
	var ver model.ArtifactVersion
	if err := s.db.First(&ver, artifactID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, ErrArtifactNotFound
		}
		return nil, nil, err
	}
	data, err := os.ReadFile(ver.ArchivePath)
	if err != nil {
		return nil, nil, fmt.Errorf("read archived artifact: %w", err)
	}
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	if actual != ver.SHA256 {
		return nil, nil, fmt.Errorf("%w: expected %s, got %s", ErrArtifactSHA256Check, ver.SHA256, actual)
	}
	return &ver, data, nil
}

func (s *ArtifactService) pruneOld(pipelineID uint, keep int) error {
	var all []model.ArtifactVersion
	if err := s.db.Where("pipeline_id = ?", pipelineID).Order("id DESC").Find(&all).Error; err != nil {
		return err
	}
	if len(all) <= keep {
		return nil
	}
	for _, old := range all[keep:] {
		_ = os.Remove(old.ArchivePath)
		_ = s.db.Delete(&model.ArtifactVersion{}, old.ID).Error
	}
	return nil
}
