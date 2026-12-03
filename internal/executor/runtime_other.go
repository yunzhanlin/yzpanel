//go:build !linux

package executor

import (
	"context"
	"net/http"
)

func runtimeRoutes(m *http.ServeMux)                                {}
func runtimeInventory(context.Context) ([]map[string]any, []string) { return nil, nil }
