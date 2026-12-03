//go:build linux

package executor

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"testing"
)

// This source-wiring gate complements actual copy/fsync/seal/command tests.
// An independently correct helper cannot certify an installer that never calls it.
func TestIntegratedRuntimeInstallerInvokesBothOriginalPublicationContracts(t *testing.T) {
	raw, err := os.ReadFile("install_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	source, err := parser.ParseFile(token.NewFileSet(), "install_linux.go", raw, 0)
	if err != nil {
		t.Fatal(err)
	}
	funcs := map[string]*ast.FuncDecl{}
	for _, decl := range source.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok {
			funcs[f.Name.Name] = f
		}
	}
	calls := func(name string) map[string][]token.Pos {
		t.Helper()
		f := funcs[name]
		if f == nil {
			t.Fatal("missing actual installer entry", name)
		}
		result := map[string][]token.Pos{}
		ast.Inspect(f.Body, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			var label string
			switch v := c.Fun.(type) {
			case *ast.Ident:
				label = v.Name
			case *ast.SelectorExpr:
				if x, ok := v.X.(*ast.Ident); ok {
					label = x.Name + "." + v.Sel.Name
				}
			}
			if label != "" {
				result[label] = append(result[label], c.Pos())
			}
			return true
		})
		return result
	}
	install := calls("InstallJob")
	for _, name := range []string{"runtimeInstallExecutionUnit", "prepareRuntimeBuildAttempt", "prepareRuntimeAttemptSource", "withRuntimePHPCompilerGC", "runtimePHPCompilerGCPolicy", "runtimecatalog.RuntimeInstallAdmission", "admitRuntimePHPWorkerMemory", "prepareRuntimePHPBuildSource", "sealRuntimePHPPublication", "syncRuntimeDirs"} {
		if len(install[name]) != 1 {
			t.Fatalf("actual InstallJob must invoke %s exactly once, got %d", name, len(install[name]))
		}
	}
	for _, pair := range [][2]string{{"runtimeInstallExecutionUnit", "prepareRuntimeBuildAttempt"}, {"prepareRuntimeBuildAttempt", "prepareRuntimeAttemptSource"}, {"prepareRuntimePHPBuildSource", "sealRuntimePHPPublication"}, {"sealRuntimePHPPublication", "json.MarshalIndent"}, {"json.MarshalIndent", "os.Rename"}, {"os.Rename", "syncRuntimeDirs"}} {
		if len(install[pair[1]]) != 1 || install[pair[0]][0] >= install[pair[1]][0] {
			t.Fatal("installer publication order lost", pair)
		}
	}
	command := calls("buildCommand")
	for _, name := range []string{"runtimePHPCompilerGCPolicy", "waitRuntimePHPWorkerMemory", "beginRuntimeCompilerScope", "runtimeBuildIdentityArgs", "scope.collect", "scope.writeCollectionDiagnostics"} {
		if len(command[name]) != 1 {
			t.Fatal("actual compiler command missing one original boundary", name)
		}
	}
	if command["waitRuntimePHPWorkerMemory"][0] >= command["beginRuntimeCompilerScope"][0] || command["runtimeBuildIdentityArgs"][0] >= command["cmd.Run"][0] {
		t.Fatal("compiler boundary happens after dispatch")
	}
}
