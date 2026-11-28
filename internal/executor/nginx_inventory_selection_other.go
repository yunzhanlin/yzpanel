//go:build !linux

package executor

import "context"

func (s *Service) lockNginxInventory(context.Context) (func(), bool, error) {
	return func() {}, false, nil
}
