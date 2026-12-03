//go:build linux

package executor

import (
	"errors"
	"fmt"
	"os"
	"runtime/debug"
)

// age's unchanged default scrypt logN=18,r=8 needs 256 MiB for V alone.
// Require additional headroom for the Go runtime and authenticated streaming
// buffers. This is conservative admission, not a reservation or a hard cap.
const recoverySetKDFMemoryMinimum uint64 = 384 << 20

var errRecoverySetMemory = errors.New("恢复集合加解密内存不足或无法确认")

func admitRecoverySetKDF(read func(string) ([]byte, error)) error {
	available, err := runtimeBuildMemory(read)
	if err != nil {
		return fmt.Errorf("%w：未开始密码派生，请检查系统及服务内存限制后重试原任务", errRecoverySetMemory)
	}
	if available < recoverySetKDFMemoryMinimum {
		return fmt.Errorf("%w：当前有效余量 %d MiB，需要至少 %d MiB；未开始密码派生，请释放内存后重试原任务", errRecoverySetMemory, available>>20, recoverySetKDFMemoryMinimum>>20)
	}
	return nil
}

func checkRecoverySetKDFMemory() error {
	// A previous authenticated decrypt may leave an unreachable scrypt heap
	// resident in this same process. Return only unused Go pages first, then
	// measure the real host/cgroup headroom again. Active buffers and other
	// services still count; the384MiB gate and KDF parameters stay unchanged.
	debug.FreeOSMemory()
	return admitRecoverySetKDF(os.ReadFile)
}
