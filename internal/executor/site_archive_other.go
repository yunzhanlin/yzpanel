//go:build !linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"net/http"
)

func (s *Service) siteArchiveRoutes(m *http.ServeMux) {}
func (s *Service) ArchiveSite(context.Context, core.SiteArchiveRequest) (core.ApplyResult, error) {
	return core.ApplyResult{Restored: true}, errors.New("网站归档仅支持 Linux")
}
func (s *Service) removeSiteArchiveTransaction(string) error  { return nil }
func (s *Service) siteArchiveRestoreGlobalGuard(string) error { return nil }
func validRootArchiveRestoreRequest(core.ApplyRequest) bool   { return false }
func (s *Service) restoreArchivedSite(context.Context, core.ApplyRequest) (core.ApplyResult, error) {
	return core.ApplyResult{Status: "needs_attention"}, errors.New("归档恢复仅支持 Linux")
}
func (s *Service) ackArchiveRestore(siteApplyRecord, core.SiteApplyAcknowledgement) error {
	return errors.New("归档恢复确认仅支持 Linux")
}
func (s *Service) siteOperationRecoveryPending(in core.ApplyRequest) (bool, error) {
	return s.siteWorkerRecoveryPending(in)
}
func (s *Service) recoverSiteOperation(in core.ApplyRequest) (core.ApplyResult, error, bool) {
	return s.recoverSiteWorkerOperation(in)
}
