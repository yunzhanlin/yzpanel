//go:build linux

package executor

import (
	"context"
	"errors"
	"os/exec"
	"time"
)

type intrusionStartupProtectionShapeSnapshot struct {
	Proof                                                              intrusionStartupProtectionShapeProof
	Full, Directory, NativeRules, RemainingRuleset, RemainingDirectory []byte
}

// Two fixed read verbs, a separate finite buffer for the complete 512-rule
// target, and no command/path arguments from RPC. Ordinary Inspect, the old
// 192KiB remainder and the Fail2ban read batch limits remain unchanged.
func readIntrusionStartupShapeJSON(ctx context.Context, directory bool) ([]byte, error) {
	before, e := intrusionBackendProgramRead("/usr/sbin/nft", false)
	if e != nil {
		return nil, e
	}
	noun := "ruleset"
	if directory {
		noun = "tables"
	}
	cmd := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", noun)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	stdout := &boundedBuffer{max: intrusionStartupShapeBytes}
	stderr := &boundedBuffer{max: 4096}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	e = cmd.Run()
	after, ae := intrusionBackendProgramRead("/usr/sbin/nft", false)
	if e != nil || ctx.Err() != nil || stdout.truncated || stderr.truncated || stderr.Len() != 0 || ae != nil || before != after {
		return stdout.Bytes(), errors.New("固定完整nft读取失败/截断/程序改变，未作完整核验")
	}
	return stdout.Bytes(), nil
}

func (c *intrusionNftCAS) readStartupProtectionShape(ctx context.Context, p intrusionStartupProtectionModel, generation uint32) (out intrusionStartupProtectionShapeSnapshot, err error) {
	defer func() {
		if err != nil {
			c.retired = true
		}
	}()
	if e := validateIntrusionStartupProtectionModel(p); e != nil {
		return out, e
	}
	if e := c.valid(ctx); e != nil || c.ns != p.Spec.NetNS {
		return out, errors.New("完整目标观察socket范围不同")
	}
	bounded, done := context.WithTimeout(ctx, 8*time.Second)
	defer done()
	before, e := c.generation(bounded)
	if e != nil || before != generation {
		return out, errors.New("完整目标观察前代次不同")
	}
	out.Full, err = readIntrusionStartupShapeJSON(bounded, false)
	if err != nil {
		return out, err
	}
	out.Directory, err = readIntrusionStartupShapeJSON(bounded, true)
	if err != nil {
		return out, err
	}
	var rules intrusionStartupNativeRulesProof
	rules, out.NativeRules, err = c.readStartupProtectionRules(bounded, p, generation)
	if err != nil {
		return out, err
	}
	out.Proof, out.RemainingRuleset, out.RemainingDirectory, err = inspectIntrusionStartupProtectionShape(p, out.Full, out.Directory, rules)
	if err != nil {
		return out, err
	}
	after, e := c.generation(bounded)
	if e != nil || after != generation {
		return out, errors.New("完整目标观察后代次不同")
	}
	return out, nil
}
