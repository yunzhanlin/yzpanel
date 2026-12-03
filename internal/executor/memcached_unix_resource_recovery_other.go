//go:build !linux

package executor

import "context"

func StartMemcachedUnixResourceRecovery(context.Context) {}
