//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

const intrusionLegacyAction = "iptables-multiport"

type intrusionLegacyActionObservation struct {
	Format       int                   `json:"format"`
	PID          string                `json:"pid"`
	ProcessStart string                `json:"process_start"`
	Version      string                `json:"version"`
	Actions      []string              `json:"actions"`
	Recipe       intrusionActionRecipe `json:"recipe"`
}

// Comparison values derived from the packaged stock multiport action. These
// observed strings are never commands to execute or accept from a request.
func intrusionStockLegacyValues(ports []int, chainProperty string) (map[string]string, error) {
	if intrusionJournalPorts(ports) != nil || chainProperty != "INPUT" && chainProperty != "<known/chain>" {
		return nil, errors.New("旧动作端口或原链身份不受支持")
	}
	labels := make([]string, len(ports))
	for i, p := range ports {
		labels[i] = strconv.Itoa(p)
	}
	rule := "-p $proto -m multiport --dports " + strings.Join(labels, ",") + " -j f2b-sshd"
	loop := "for proto in $(echo 'tcp' | sed 's/,/ /g'); do\n"
	return map[string]string{
		"actionstart": "{ <iptables> -C f2b-sshd -j RETURN >/dev/null 2>&1; } || { <iptables> -N f2b-sshd || true; <iptables> -A f2b-sshd -j RETURN; }\n" + loop + fmt.Sprintf("{ <iptables> -C INPUT %s >/dev/null 2>&1; } || { <iptables> -I INPUT %s; }\ndone", rule, rule),
		"actionstop":  loop + "<iptables> -D INPUT " + rule + "\ndone\n<iptables> -F f2b-sshd\n<iptables> -X f2b-sshd",
		"actionflush": "<iptables> -F f2b-sshd",
		"actioncheck": loop + "<iptables> -C INPUT " + rule + "\ndone",
		"actionban":   "<iptables> -I f2b-sshd 1 -s <ip> -j <blocktype>",
		"actionunban": "<iptables> -D f2b-sshd -s <ip> -j <blocktype>",
		"port":        strings.Join(labels, ","), "protocol": "tcp", "chain": chainProperty,
		"name": "sshd", "actname": intrusionLegacyAction,
		"blocktype": "REJECT --reject-with icmp-port-unreachable", "returntype": "RETURN", "lockingopt": "-w",
		"iptables": "iptables <lockingopt>", "iptables?family=inet6": "ip6tables <lockingopt>",
		"blocktype?family=inet6": "REJECT --reject-with icmp6-port-unreachable",
		"actionreban":            "", "actionreload": "", "actionrepair": "", "timeout": "60",
	}, nil
}

func intrusionLegacyRecipeValidate(recipe intrusionActionRecipe) ([]int, error) {
	if recipe.Format != 1 || recipe.Action != intrusionLegacyAction {
		return nil, errors.New("旧防护动作完整身份未知")
	}
	ports, err := intrusionV2PortList(recipe.Values["port"] + "\n")
	if err != nil {
		return nil, err
	}
	expected, err := intrusionStockLegacyValues(ports, recipe.Values["chain"])
	if err != nil {
		return nil, err
	}
	epoch, err := strconv.ParseUint(recipe.Values["banEpoch"], 10, 53)
	if err != nil || strconv.FormatUint(epoch, 10) != recipe.Values["banEpoch"] {
		return nil, errors.New("旧防护动作代次未知或不规范")
	}
	expected["banEpoch"] = recipe.Values["banEpoch"]
	keys := []string{"ESCAPE_CRE", "ESCAPE_VN_CRE"}
	for key := range expected {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, recipe.Properties) || !reflect.DeepEqual(expected, recipe.Values) {
		return nil, errors.New("旧防护动作含未知命令、附加字段或不同完整范围；未接管")
	}
	return ports, nil
}

func intrusionLegacyActionDecode(raw []byte, pid, start string) (intrusionLegacyActionObservation, error) {
	var out intrusionLegacyActionObservation
	if _, err := intrusionFail2banProcess("MainPID=" + pid + "\nActiveState=active\n"); err != nil || !intrusionProcessTicksValid(start) {
		return out, errors.New("旧动作观察缺少完整进程身份")
	}
	if len(raw) == 0 || len(raw) > 24<<10 || decodeIntrusionV2JSON(raw, &out) != nil || out.Format != 1 || out.PID != pid || out.ProcessStart != start || out.Version != "1.0.2" && out.Version != "1.1.0" || !slices.Equal(out.Actions, []string{intrusionLegacyAction}) && !slices.Equal(out.Actions, []string{intrusionLegacyAction, "nftables"}) {
		return out, errors.New("旧动作观察不属于原进程或闭合的动作范围")
	}
	_, err := intrusionLegacyRecipeValidate(out.Recipe)
	return out, err
}

func (s *Service) readIntrusionLegacyAction(ctx context.Context, pid, start string) (intrusionLegacyActionObservation, error) {
	var out intrusionLegacyActionObservation
	if ctx.Err() != nil {
		return out, errors.New("旧动作只读检查已取消；未执行探测")
	}
	if _, err := intrusionFail2banProcess("MainPID=" + pid + "\nActiveState=active\n"); err != nil || !intrusionProcessTicksValid(start) || s.Config.Inspect == nil {
		return out, errors.New("旧动作检查缺少原进程或固定只读执行器")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	raw, err := s.Config.Inspect(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionReadOnlyBatchScript, pid, "legacy-action")
	if err != nil || ctx.Err() != nil {
		return out, errors.New("旧动作完整检查未完成；保留原状态，未重试或切换")
	}
	return intrusionLegacyActionDecode([]byte(raw), pid, start)
}
