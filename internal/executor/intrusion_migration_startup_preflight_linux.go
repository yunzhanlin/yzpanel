//go:build linux

package executor

import (
	"context"
	"errors"
	"reflect"
	"time"
)

// A read-only eligibility observation of the loaded definition and complete
// on-disk startup image. This is NOT the mutation controller's stronger live
// manager/PIDFD/program qualification, and never grants dispatch authority.
// Reuse the exact stock validators: an existing managed launcher cannot be
// silently classified as a fresh stock installation just because it uses the
// same legacy firewall action.
func (s *Service) inspectIntrusionMigrationStartup(ctx context.Context, observedPID string) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if s.Config.Inspect == nil {
		return errors.New("缺服务启动定义只读检查")
	}
	read := func() (map[string]string, intrusionStartupImage, error) {
		raw, err := s.Config.Inspect(ctx, "/usr/bin/systemctl", "show", "fail2ban.service", "--all", intrusionStartupProperties)
		if err != nil {
			return nil, intrusionStartupImage{}, err
		}
		props, err := intrusionStartupService(raw)
		if err != nil || props["MainPID"] != observedPID {
			return nil, intrusionStartupImage{}, errors.New("服务启动定义与原配置观察不一致")
		}
		image, err := s.readIntrusionStartupImage()
		if err != nil {
			return nil, image, err
		}
		return props, image, intrusionStartupStockImage(image)
	}
	first, image, err := read()
	if err != nil {
		return err
	}
	second, again, err := read()
	if err != nil || !reflect.DeepEqual(first, second) || !reflect.DeepEqual(image, again) {
		return errors.New("服务启动定义或文件在检查期间改变")
	}
	return ctx.Err()
}
