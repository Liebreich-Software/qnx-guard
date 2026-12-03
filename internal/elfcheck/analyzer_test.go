package elfcheck

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/qnx-guard/qnx-guard/internal/model"
)

func hasRule(ff []model.Finding, id string) bool {
	for _, f := range ff {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func TestRealVulnerableELFBinary(t *testing.T) {
	p := filepath.Join("..", "..", "examples", "vulnerable_automotive_ecu", "bin", "sensor_gateway")
	if _, err := os.Stat(p); err != nil {
		t.Skipf("fixture binary not built yet: %v", err)
	}
	if !IsELF(p) {
		t.Fatalf("expected IsELF=true for %s", p)
	}
	rep, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.IsQNXBinary || !rep.QNTStackPresent || rep.QNTStackNoExec {
		t.Fatalf("expected QNT_STACK executable note detected, got %+v", rep)
	}
	if rep.NX || rep.PIE || rep.StackCanary || rep.RELRO == "Full" {
		t.Fatalf("expected unhardened flags on vulnerable ELF, got %+v", rep)
	}
	for _, want := range []string{"QNX8-ELF-001", "QNX8-ELF-002", "QNX8-ELF-003", "QNX8-ELF-004", "QNX8-ELF-005", "QNX8-ELF-006"} {
		if !hasRule(ff, want) {
			t.Fatalf("expected finding %s on vulnerable ELF, got %+v", want, ff)
		}
	}
}

func TestRealHardenedELFBinary(t *testing.T) {
	p := filepath.Join("..", "..", "examples", "hardened_automotive_ecu", "bin", "sensor_gateway")
	if _, err := os.Stat(p); err != nil {
		t.Skipf("fixture binary not built yet: %v", err)
	}
	rep, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.IsQNXBinary || !rep.QNTStackPresent || !rep.QNTStackNoExec {
		t.Fatalf("expected QNT_STACK noexec=true on hardened ELF, got %+v", rep)
	}
	if !rep.NX || !rep.PIE || rep.RELRO != "Full" || !rep.StackCanary || !rep.Fortify {
		t.Fatalf("expected full hardening on hardened ELF, got %+v", rep)
	}
	if len(ff) != 0 {
		t.Fatalf("expected 0 findings on hardened ELF, got %+v", ff)
	}
}

func TestQNTStackNoteParserBothStates(t *testing.T) {
	// Executable stack: noexecFlag = 0
	bufExec := make([]byte, 28)
	binary.LittleEndian.PutUint32(bufExec[0:4], 4)  // namesz
	binary.LittleEndian.PutUint32(bufExec[4:8], 12) // descsz
	binary.LittleEndian.PutUint32(bufExec[8:12], 3) // QNT_STACK
	copy(bufExec[12:16], []byte("QNX\x00"))
	binary.LittleEndian.PutUint32(bufExec[16:20], 0)    // stacksize
	binary.LittleEndian.PutUint32(bufExec[20:24], 4096) // stackalloc
	binary.LittleEndian.PutUint32(bufExec[24:28], 0)    // executable=yes

	repExec := model.ELFSecurityReport{NX: true}
	parseNotes(bufExec, binary.LittleEndian, &repExec)
	if !repExec.QNTStackPresent || repExec.QNTStackNoExec || repExec.NX {
		t.Fatalf("expected executable QNT_STACK to set NX=false, got %+v", repExec)
	}

	// Non-executable stack: noexecFlag = 1
	binary.LittleEndian.PutUint32(bufExec[24:28], 1)
	repNX := model.ELFSecurityReport{NX: true}
	parseNotes(bufExec, binary.LittleEndian, &repNX)
	if !repNX.QNTStackPresent || !repNX.QNTStackNoExec || !repNX.NX {
		t.Fatalf("expected non-executable QNT_STACK to keep NX=true, got %+v", repNX)
	}
}

func TestInsecureRPathDetection(t *testing.T) {
	bad := []string{".", "./lib", "/tmp/evil", "/var/tmp", "$ORIGIN/../lib", "relative/path"}
	for _, b := range bad {
		if !isInsecureRPath(b) {
			t.Fatalf("expected %q to be flagged as insecure RPATH", b)
		}
	}
	good := []string{"/proc/boot:/lib", "/usr/lib", "$ORIGIN/lib"}
	for _, g := range good {
		if isInsecureRPath(g) {
			t.Fatalf("did not expect %q to be flagged as insecure RPATH", g)
		}
	}
}

func TestIsELFNegativeControl(t *testing.T) {
	p := filepath.Join(t.TempDir(), "not_an_elf.txt")
	_ = os.WriteFile(p, []byte("hello qnx 8.0"), 0o644)
	if IsELF(p) {
		t.Fatalf("text file must not be classified as ELF")
	}
}
