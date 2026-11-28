package core

import (
	"context"
	"log"
	"time"
)

// Notification materialization runs without a browser. Its source identities
// deduplicate repeated polls and survive restarts. External delivery is separate.
func RunNotificationWorker(ctx context.Context, s *Store) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	reconciled := false
	for {
		if ctx.Err() != nil {
			return
		}
		if !reconciled {
			if err := s.recoverNotificationMailAttempts(); err == nil {
				reconciled = true
			} else {
				log.Print("notification delivery recovery unavailable")
			}
		}
		if err := s.syncNotifications(); err != nil {
			log.Print("notification materialization failed")
		} else if reconciled {
			if err := s.deliverNextNotificationMail(ctx, nil); err != nil && ctx.Err() == nil {
				log.Print("notification delivery unavailable")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
