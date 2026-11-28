//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"local/panel/internal/core"
)

// Local recovery also works when the installer refuses to replace a release
// with an unresolved security transaction. It uses the same controller as
// the executor RPC and accepts only the exact original ID and plan digest.
func RecoverIntrusionTransaction(input io.Reader, add func(string)) error {
	if os.Geteuid() != 0 {
		return errors.New("防入侵本机恢复需要 root")
	}
	var request struct {
		JobID         string `json:"recovery_job_id"`
		TransactionID string `json:"transaction_id"`
		PlanSHA256    string `json:"plan_sha256"`
	}
	raw, err := io.ReadAll(io.LimitReader(input, 4097))
	if err != nil || len(raw) > 4096 || decodeIntrusionV2JSON(raw, &request) != nil || !core.ValidID(request.JobID) {
		return errors.New("防入侵本机恢复请求格式或恢复任务身份无效")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s := New(Config{StateDir: "/var/lib/panel-executor"})
	ctx = context.WithValue(ctx, intrusionJobContextKey{}, request.JobID)
	return s.recoverIntrusionOperation(ctx, map[string]any{
		"transaction_id": request.TransactionID,
		"plan_sha256":    request.PlanSHA256,
	}, add)
}
