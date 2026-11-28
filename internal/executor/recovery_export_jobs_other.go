//go:build !linux

package executor

import "net/http"

func (s *Service) recoveryExportRoutes(m *http.ServeMux) {}
