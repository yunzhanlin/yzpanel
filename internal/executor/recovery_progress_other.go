//go:build !linux

package executor

import "net/http"

func (s *Service) recoveryProgressRoutes(m *http.ServeMux) {}
