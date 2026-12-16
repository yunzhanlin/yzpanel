//go:build !linux

package executor

import "net/http"

func (s *Service) siteQuotaRoutes(m *http.ServeMux) {}
