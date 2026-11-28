//go:build !linux

package executor

import "errors"

func (s *Service) ackApacheArchiveReadOnly(siteApplyRecord) error {
	return errors.New("Apache 归档确认仅支持 Linux 执行器")
}
