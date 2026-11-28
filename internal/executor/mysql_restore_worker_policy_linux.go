//go:build linux

package executor

import (
	"errors"
	"io"
	"os"
)

// systemd252 serializes a transient RestrictNamespaces=yes as an empty
// assignment. A fixed prefix drop-in retains the restriction on daemon-reload.
// The package transaction installs it; a recovery worker never creates it.
const mysqlWholeRecoveryNamespacePolicyPath = "/etc/systemd/system/panel-mysql-restore-recovery-.service.d/10-namespace.conf"
const mysqlWholeRecoveryNamespacePolicy = "[Service]\nRestrictNamespaces=yes\n"

func verifyMySQLWholeRecoveryNamespacePolicyAt(root string) error {
	// Share root-owned O_NOFOLLOW traversal without accepting a caller-chosen
	// policy name. Observation does not create or repair configuration.
	fd, e := openSSHTrusted(root, mysqlWholeRecoveryNamespacePolicyPath, false)
	if e != nil {
		return errors.New("恢复工作缺少可信的固定命名空间策略")
	}
	f := os.NewFile(uintptr(fd), "mysql-recovery-namespace-policy")
	defer f.Close()
	before, e := sshIdentity(fd)
	if e != nil || before.UID != 0 || before.GID != 0 || before.Links != 1 || before.Mode&0o7777 != 0o644 || before.Size != int64(len(mysqlWholeRecoveryNamespacePolicy)) {
		return errors.New("恢复工作固定命名空间策略的归属或权限变化")
	}
	raw, e := io.ReadAll(io.LimitReader(f, int64(len(mysqlWholeRecoveryNamespacePolicy)+1)))
	after, statErr := sshIdentity(fd)
	if e != nil || statErr != nil || before != after || string(raw) != mysqlWholeRecoveryNamespacePolicy {
		return errors.New("恢复工作固定命名空间策略内容变化，未接管")
	}
	return nil
}
