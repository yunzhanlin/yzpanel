//go:build linux

package executor

import (
	"slices"
	"testing"
)

func TestPHPVersionFunctionReportPreservesOriginalNames(t *testing.T) {
	got, err := parseFPMDisabledFunctions("PHP Version => 8.5.13\n\ndisable_functions => Exec,popen, shell_exec => Exec,popen, shell_exec\n")
	if err != nil || !slices.Equal(got, []string{"exec", "popen", "shell_exec"}) {
		t.Fatal("the original runtime restriction list could not be recovered", got, err)
	}
	got, err = parseFPMDisabledFunctions("disable_functions => no value => no value\n")
	if err != nil || len(got) != 0 {
		t.Fatal("unconfigured runtime did not return an empty restriction list", got, err)
	}
	for _, text := range []string{
		"disable_functions => syslog",
		"disable_functions => syslog => exec\n",
		"disable_functions => invalid;name => invalid;name\n",
		"disable_functions => no value => no value\ndisable_functions => no value => no value\n",
	} {
		if _, err := parseFPMDisabledFunctions(text); err == nil {
			t.Fatal("accepted an invalid or partial base runtime report")
		}
	}
}
