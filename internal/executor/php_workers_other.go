//go:build !linux

package executor

import (
	"context"
	"local/panel/internal/core"
	"net/http"
)

func (s *Service) phpWorkerRoutes(m *http.ServeMux)                    {}
func (s *Service) checkPHPWorkerSiteChange(in core.ApplyRequest) error { return nil }

func (s *Service) StartPHPWorkerOperations() error { return nil }
func (s *Service) phpWorkerMutationBusy() error    { return nil }

// Linux-only durable worker transactions; other adapters keep their static sites.
type siteWorkerTransition struct{}

func (s *Service) beginSiteWorkerTransition(ctx context.Context, in core.ApplyRequest, add func(string)) (*siteWorkerTransition, error) {
	return nil, nil
}
func (t *siteWorkerTransition) publish(context.Context) error        { return nil }
func (t *siteWorkerTransition) finish(bool, *core.ApplyResult) error { return nil }
func (s *Service) recoverSiteWorkerOperation(core.ApplyRequest) (core.ApplyResult, error, bool) {
	return core.ApplyResult{}, nil, false
}
func (s *Service) removeSiteWorkerTransaction(string) error { return nil }
func (s *Service) phpWorkerSiteMutationGuard(string) error  { return nil }

func (s *Service) lockSiteWorkerFiles(string) func()                         { return func() {} }
func (s *Service) siteWorkerRecoveryPending(core.ApplyRequest) (bool, error) { return false, nil }
