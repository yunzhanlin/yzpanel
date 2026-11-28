//go:build linux

package executor

import (
	_ "embed"
	"encoding/json"
	"errors"
	"reflect"
)

//go:embed intrusion_ticket_action.py
var intrusionTicketActionBody string

const intrusionBackendTicketDirectory = "intrusion-backend-ticket-actions"

// This is a pure, closed renderer, not a dispatcher or a new API. The native
// coordinator must separately require its original lock, armed observer,
// guard, step intent and complete phase CAS before registering this action.
// The generated module accepts no constructor options, commands or paths.
func renderIntrusionTicketAction(g intrusionBackendGuard, raw []byte) ([]byte, error) {
	stored, err := intrusionBackendGuardDecode(raw)
	if err != nil || !reflect.DeepEqual(stored, g) {
		return nil, errors.New("封禁对象交接程序缺少同一完整原守卫")
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return nil, err
	}
	values, err := intrusionStockActionValues(p.TargetPolicy, "nft", "<known/chain>")
	if err != nil {
		return nil, err
	}
	values["banEpoch"] = "0"
	sealed := struct {
		Format      int                    `json:"format"`
		ID          string                 `json:"id"`
		Attempt     string                 `json:"attempt"`
		GuardSHA256 string                 `json:"guard_sha256"`
		Boot        string                 `json:"boot"`
		PID         string                 `json:"pid"`
		Start       string                 `json:"start"`
		Version     string                 `json:"version"`
		Legacy      intrusionActionRecipe  `json:"legacy"`
		Target      map[string]string      `json:"target"`
		Bans        []string               `json:"bans"`
		Policy      intrusionManagedPolicy `json:"policy"`
	}{1, g.ID, g.Attempt, hardeningJournalDigest(raw), p.BootID, p.Observation.Legacy.PID,
		p.Observation.Legacy.ProcessStart, p.Observation.Legacy.Version, p.Observation.Legacy.Recipe, values, g.Kernel.CurrentTiming.Bans, p.TargetPolicy}
	data, err := json.Marshal(sealed)
	if err != nil || len(data) > 128<<10 {
		return nil, errors.New("封禁对象交接固定图像无法完整编码")
	}
	literal, err := json.Marshal(string(data))
	if err != nil {
		return nil, err
	}
	return []byte("import json\n_PANEL = json.loads(" + string(literal) + ")\n" + intrusionTicketActionBody), nil
}
