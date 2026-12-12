//go:build !linux

package executor

import "context"

func (s *Service) lockWAFSiteMutation() (func(), error) { return func() {}, nil }

func (s *Service) lockWAFSiteMutationContext(context.Context) (func(), error) {
	return s.lockWAFSiteMutation()
}

func (s *Service) preserveWAFBodySiteConfig(content, _ string) (string, error) {
	return content, nil
}
