package executor

import (
	"context"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"time"
)

const siteConfigurationReadyTimeout = 30 * time.Second
const siteConfigurationReadyInterval = 200 * time.Millisecond

// A successful reload command only acknowledges the signal. The master may
// still be parsing native WAF rules while old workers serve the old marker.
// Keep checking the exact target identity; an HTTP200 alone is insufficient.
func awaitSiteConfiguration(ctx context.Context, verify func(context.Context) error) error {
	return awaitSiteConfigurationWithin(ctx, siteConfigurationReadyTimeout, siteConfigurationReadyInterval, verify)
}

func awaitSiteConfigurationWithin(ctx context.Context, budget, interval time.Duration, verify func(context.Context) error) error {
	ready, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var last error
	finished := func() error {
		cause := ready.Err()
		if ctx.Err() != nil {
			cause = ctx.Err()
		}
		return fmt.Errorf("等待网站当前配置生效失败: %w", errors.Join(cause, last))
	}
	for {
		if ready.Err() != nil {
			return finished()
		}
		err := verify(ready)
		// A callback completing after cancellation must not commit the change.
		if ready.Err() != nil {
			if err != nil && (last == nil || (!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded))) {
				last = err
			}
			return finished()
		}
		if err == nil {
			return nil
		}
		last = err
		timer := time.NewTimer(interval)
		select {
		case <-ready.Done():
			timer.Stop()
			return finished()
		case <-timer.C:
		}
	}
}

func waitForSiteIngress(ctx context.Context, site core.Site, legacy bool) error {
	return awaitSiteConfiguration(ctx, func(probe context.Context) error {
		return verifySiteIngress(probe, site, legacy)
	})
}
