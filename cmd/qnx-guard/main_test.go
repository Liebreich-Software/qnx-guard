package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func buildTestBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "qnx-guard-test")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}
	return bin
}

func TestCLIAuditFailOnGateAndOutputs(t *testing.T) {
	bin := buildTestBinary(t)
	root := filepath.Join("..", "..")
	outDir := filepath.Join(t.TempDir(), "reports")

	// Vulnerable ECU with --fail-on high must exit with code 2
	cmd := exec.Command(bin, "audit", filepath.Join(root, "examples", "vulnerable_automotive_ecu"), "--fail-on", "high", "--out-dir", outDir)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit code on vulnerable ECU with --fail-on high")
	}
	if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 2 {
		t.Fatalf("expected exit code 2, got %v\n%s", err, string(out))
	}
	for _, f := range []string{"report.json", "report.sarif", "report.md", "dashboard.html"} {
		if _, statErr := os.Stat(filepath.Join(outDir, f)); statErr != nil {
			t.Fatalf("expected generated output file %s: %v", f, statErr)
		}
	}

	// Hardened ECU with --fail-on low must exit with code 0
	cmd2 := exec.Command(bin, "audit", filepath.Join(root, "examples", "hardened_automotive_ecu"), "--fail-on", "low")
	out2, err2 := cmd2.CombinedOutput()
	if err2 != nil {
		t.Fatalf("expected exit code 0 on hardened ECU, got %v\n%s", err2, string(out2))
	}
	if !strings.Contains(string(out2), "100/100") {
		t.Fatalf("expected 100/100 score on hardened ECU, got:\n%s", string(out2))
	}
}

func TestCLIFixMigrateChecksecAndRules(t *testing.T) {
	bin := buildTestBinary(t)
	root := filepath.Join("..", "..")

	// fix subcommand
	outFix, err := exec.Command(bin, "fix", filepath.Join(root, "examples", "vulnerable_automotive_ecu")).CombinedOutput()
	if err != nil {
		t.Fatalf("fix failed: %v\n%s", err, string(outFix))
	}
	if !strings.Contains(string(outFix), "type init_t;") || !strings.Contains(string(outFix), "secpolcompile") {
		t.Fatalf("unexpected fix output:\n%s", string(outFix))
	}

	// migrate subcommand
	outMig, err := exec.Command(bin, "migrate", filepath.Join(root, "examples", "legacy_qnx71_migration")).CombinedOutput()
	if err != nil {
		t.Fatalf("migrate failed: %v\n%s", err, string(outMig))
	}
	if !strings.Contains(string(outMig), "QNX8-MIG-001") || !strings.Contains(string(outMig), "QNX8-MIG-002") {
		t.Fatalf("expected migration blockers in output:\n%s", string(outMig))
	}

	// checksec subcommand
	outCS, err := exec.Command(bin, "checksec", filepath.Join(root, "examples", "hardened_automotive_ecu", "bin")).CombinedOutput()
	if err != nil {
		t.Fatalf("checksec failed: %v\n%s", err, string(outCS))
	}
	if !strings.Contains(string(outCS), "NX(ok)") || !strings.Contains(string(outCS), "Full") {
		t.Fatalf("expected hardened checksec output, got:\n%s", string(outCS))
	}

	// rules subcommand
	outRules, err := exec.Command(bin, "rules").CombinedOutput()
	if err != nil {
		t.Fatalf("rules failed: %v\n%s", err, string(outRules))
	}
	if !strings.Contains(string(outRules), "QNX8-BLD-001") || !strings.Contains(string(outRules), "QNX8-COR-001") {
		t.Fatalf("expected rules catalog output")
	}
}
