//go:build linux

package executor

import (
	_ "embed"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

//go:embed testdata/m499-owner-contract.py
var intrusionM499OwnerContract string

func TestIntrusionTargetOriginProductionPythonContract(t *testing.T) {
	cmd := exec.Command("python3", "-I", "-B", "-c", intrusionM499OwnerContract, t.TempDir())
	cmd.Stdin = strings.NewReader(intrusionTicketActionBody)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatal(err, string(out))
	}
	var proof struct {
		Passed      bool     `json:"passed"`
		Cases       []string `json:"cases"`
		Constructed bool     `json:"constructed_native_adapter"`
	}
	if json.Unmarshal(out, &proof) != nil || !proof.Passed || len(proof.Cases) != 12 || !proof.Constructed {
		t.Fatal("actual AST contract", string(out))
	}
}
