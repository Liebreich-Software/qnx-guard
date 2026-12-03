package correlator

import (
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

func TestE2EVulnerableAutomotiveECU(t *testing.T) {
	dir := filepath.Join("..", "..", "examples", "vulnerable_automotive_ecu")
	rep, err := RunAudit(dir, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ArtifactsCount < 5 {
		t.Fatalf("expected >=5 artifacts audited, got %d", rep.ArtifactsCount)
	}
	if rep.Grade != "F" || rep.Score > 20 {
		t.Fatalf("expected Grade F and low score on vulnerable ECU, got score=%d grade=%s", rep.Score, rep.Grade)
	}
	for _, s := range rep.Standards {
		if s.Passed {
			t.Fatalf("expected standard %s to FAIL on vulnerable ECU", s.Standard)
		}
	}
	// Verify cross-artifact correlation rules fired!
	for _, want := range []string{
		"QNX8-COR-002", // service started before secpolpush
		"QNX8-COR-003", // on -T ghost_diag_t undeclared in .secpol
		"QNX8-COR-004", // secpolpush without /proc/boot/secpol.bin
		"QNX8-COR-005", // unused_legacy_t declared in .secpol
		"QNX8-MIG-001", // APS removed in QNX 8.0
		"QNX8-MIG-002", // io-pkt removed in QNX 8.0
		"QNX8-ELF-001", // QNT_STACK executable + PT_GNU_STACK PF_X
		"QNX8-LOG-001", // secpol denial in slog2
		"QNX8-LOG-002", // SIGSEGV in slog2
		"QNX8-SRC-001", // ThreadCtl(_NTO_TCTL_IO)
	} {
		if !hasRule(rep.Findings, want) {
			t.Fatalf("expected finding %s on vulnerable ECU", want)
		}
	}
}

func TestE2EHardenedAutomotiveECU(t *testing.T) {
	dir := filepath.Join("..", "..", "examples", "hardened_automotive_ecu")
	rep, err := RunAudit(dir, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ArtifactsCount < 5 {
		t.Fatalf("expected >=5 artifacts audited, got %d", rep.ArtifactsCount)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("expected 0 findings on hardened ECU, got %d: %+v", len(rep.Findings), rep.Findings)
	}
	if rep.Score != 100 || rep.Grade != "A+" {
		t.Fatalf("expected 100/A+ on hardened ECU, got %d/%s", rep.Score, rep.Grade)
	}
	for _, s := range rep.Standards {
		if !s.Passed || s.Readiness != 100 {
			t.Fatalf("expected 100%% PASS for %s, got %+v", s.Standard, s)
		}
	}
}

func TestCorrelationMissingSecpolPush(t *testing.T) {
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "app.build"), []byte(`
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp -mrg
}
[+script] .script = {
    on -T slogger2_t -u 20:20 slogger2
}
`), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "app.secpol"), []byte(`
type slogger2_t;
allow_attach slogger2_t /dev/slog2;
`), 0o644)

	rep, err := RunAudit(tmp, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(rep.Findings, "QNX8-COR-001") {
		t.Fatalf("expected QNX8-COR-001 when .secpol exists but secpolpush is missing")
	}
}

func TestSingleFileAuditMode(t *testing.T) {
	p := filepath.Join("..", "..", "examples", "legacy_qnx71_migration", "legacy-71.build")
	rep, err := RunAudit(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ArtifactsCount != 1 {
		t.Fatalf("expected 1 artifact, got %d", rep.ArtifactsCount)
	}
	if !hasRule(rep.Findings, "QNX8-MIG-001") || !hasRule(rep.Findings, "QNX8-MIG-002") {
		t.Fatalf("expected migration findings on legacy 7.1 buildfile")
	}
}

func TestDeterministicFindingOrdering(t *testing.T) {
	dir := filepath.Join("..", "..", "examples", "vulnerable_automotive_ecu")
	r1, err := RunAudit(dir, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := RunAudit(dir, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if len(r1.Findings) != len(r2.Findings) {
		t.Fatalf("non-deterministic finding count")
	}
	for i := range r1.Findings {
		if r1.Findings[i].RuleID != r2.Findings[i].RuleID || r1.Findings[i].Line != r2.Findings[i].Line {
			t.Fatalf("non-deterministic finding order at index %d", i)
		}
	}
}
