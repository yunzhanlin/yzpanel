//go:build !linux

package executor

func (s *Service) lockApacheWAFSiteMutation() (func(), error) { return func() {}, nil }

// Native Apache transactions are unavailable on non-Linux fixture hosts.
func (s *Service) apacheNativeBodyNoPending() error { return nil }
