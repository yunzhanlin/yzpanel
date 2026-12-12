//go:build !linux

package executor

import "net/http"

func (s *Service) phpPoolDiagnosticRoutes(*http.ServeMux) {}
