package buildfile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/qnx-guard/qnx-guard/internal/model"
)

func writeTempBuild(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.build")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write temp buildfile: %v", err)
	}
	return p
}

func hasRule(ff []model.Finding, id string) bool {
	for _, f := range ff {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func TestProcntoASLRDisabledAndMultipleMFlags(t *testing.T) {
	// QNX semantics: last -m flag wins (-m~r overrides earlier -mr)
	p := writeTempBuild(t, `
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp -mr -m~r
}
[+script] .script = {
    secpolpush
    on -T slogger2_t -u 20:20 slogger2
}
`)
	sum, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if sum.ASLREnabled {
		t.Fatalf("expected ASLREnabled=false when final -m is -m~r")
	}
	if !hasRule(ff, "QNX8-BLD-001") {
		t.Fatalf("expected QNX8-BLD-001 for ASLR disabled")
	}
	if !hasRule(ff, "QNX8-BLD-011") {
		t.Fatalf("expected QNX8-BLD-011 for multiple -m flags")
	}
}

func TestProcntoMultipleMLastWinsSafe(t *testing.T) {
	// If the LAST -m re-enables r and g, ASLR and GuardPages must be true (no QNX8-BLD-001)
	p := writeTempBuild(t, `
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp -m~r -mrg
}
`)
	sum, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if !sum.ASLREnabled || !sum.GuardPages {
		t.Fatalf("expected ASLR=true and GuardPages=true from final -mrg, got aslr=%v guard=%v", sum.ASLREnabled, sum.GuardPages)
	}
	if hasRule(ff, "QNX8-BLD-001") {
		t.Fatalf("unexpected QNX8-BLD-001 when final -m re-enables r")
	}
	if !hasRule(ff, "QNX8-BLD-011") {
		t.Fatalf("expected QNX8-BLD-011 warning for multiple -m options")
	}
}

func TestProcntoInstrumentedKernelProdVsDev(t *testing.T) {
	p := writeTempBuild(t, `
[virtual=x86_64,bios] .bootstrap = {
    procnto-smp-instr -mrg
}
`)
	_, ffProd, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(ffProd, "QNX8-BLD-003") {
		t.Fatalf("expected QNX8-BLD-003 in prod profile")
	}
	_, ffDev, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileDev})
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(ffDev, "QNX8-BLD-003") {
		t.Fatalf("did not expect QNX8-BLD-003 in dev profile")
	}
}

func TestQconnProdVsDev(t *testing.T) {
	p := writeTempBuild(t, `
[+script] .script = {
    secpolpush
    on -T slogger2_t -u 20:20 slogger2
    qconn port=8000 &
}
`)
	_, ffProd, _ := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if !hasRule(ffProd, "QNX8-BLD-002") {
		t.Fatalf("expected QNX8-BLD-002 for qconn in prod")
	}
	_, ffDev, _ := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileDev})
	if hasRule(ffDev, "QNX8-BLD-002") {
		t.Fatalf("did not expect QNX8-BLD-002 in dev profile")
	}
}

func TestPermissionsWorldWritableAndSUID(t *testing.T) {
	p := writeTempBuild(t, `
[uid=0 gid=0 perms=0777] /proc/boot/bad1=bad1
[uid=0 gid=0 perms=4755] /proc/boot/bad2=bad2
[uid=0 gid=0 perms=a+rwx,u+s] /proc/boot/bad3=bad3
[uid=100 gid=100 perms=0555] /proc/boot/good=good
`)
	_, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(ff, "QNX8-BLD-004") {
		t.Fatalf("expected QNX8-BLD-004 for world-writable perms")
	}
	if !hasRule(ff, "QNX8-BLD-005") {
		t.Fatalf("expected QNX8-BLD-005 for SUID perms")
	}
}

func TestMkifsInvalidAttributeSyntax(t *testing.T) {
	p := writeTempBuild(t, `
[uid=0] [gid=0] /proc/boot/chained=foo
[uid = 0 perms=0555] /proc/boot/spaced=bar
`)
	_, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, f := range ff {
		if f.RuleID == "QNX8-BLD-009" {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("expected 2 QNX8-BLD-009 findings, got %d", count)
	}
}

func TestQNX80MigrationDiscontinuedAPSAndIoPkt(t *testing.T) {
	p := writeTempBuild(t, `
[virtual=x86_64,bios] .bootstrap = {
    [module=aps] procnto-smp -mrg
}
[+script] .script = {
    sched_aps SYS 60 5
    sched_aps NET 50 5
    slogger &
    on -X aps=NET io-pkt-v4-hc -d e1000
}
`)
	sum80, ff80, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if !sum80.UsesLegacyAPS || !sum80.UsesLegacyIoPkt {
		t.Fatalf("expected UsesLegacyAPS and UsesLegacyIoPkt to be true")
	}
	if !hasRule(ff80, "QNX8-MIG-001") {
		t.Fatalf("expected QNX8-MIG-001 for APS on QNX 8.0")
	}
	if !hasRule(ff80, "QNX8-MIG-002") {
		t.Fatalf("expected QNX8-MIG-002 for io-pkt on QNX 8.0")
	}
	if !hasRule(ff80, "QNX8-MIG-003") {
		t.Fatalf("expected QNX8-MIG-003 for legacy slogger")
	}

	// Same file under --target qnx71 should flag QNX7-APS-001 (>100% budget) instead of QNX8-MIG-001
	_, ff71, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX71, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(ff71, "QNX8-MIG-001") {
		t.Fatalf("did not expect QNX8-MIG-001 on qnx71 target")
	}
	if !hasRule(ff71, "QNX7-APS-001") {
		t.Fatalf("expected QNX7-APS-001 when QNX 7.1 APS sum is 110%%")
	}
}

func TestMissingSlogger2AndMissingOnTAndOnU(t *testing.T) {
	p := writeTempBuild(t, `
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp -mrg
}
[+script] .script = {
    secpolpush
    sensor_gateway &
}
`)
	_, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"QNX8-BLD-006", "QNX8-BLD-007", "QNX8-BLD-010"} {
		if !hasRule(ff, want) {
			t.Fatalf("expected rule %s, got %+v", want, ff)
		}
	}
}

func TestCleanHardenedBuildfileZeroFindings(t *testing.T) {
	p := writeTempBuild(t, `
[virtual=aarch64le,raw] .bootstrap = {
    startup-qemu-virt -Dpl011
    procnto-smp -mrg -U
}
[+script] .script = {
    secpolpush
    on -T slogger2_t -u 20:20 slogger2
    on -T io_sock_t -u 30:30 io-sock
    on -T sensor_gw_t -u 100:100 sensor_gateway
}
[uid=0 gid=0 perms=0444] /proc/boot/secpol.bin=secpol.bin
[uid=100 gid=100 perms=0555] /proc/boot/sensor_gateway=sensor_gateway
`)
	sum, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 0 {
		t.Fatalf("expected 0 findings on clean hardened buildfile, got %d: %+v", len(ff), ff)
	}
	if !sum.ASLREnabled || !sum.GuardPages || !sum.PACFlagEnabled || !sum.HasSecpolBin || !sum.HasSecpolPush || !sum.UsesIoSock {
		t.Fatalf("unexpected summary flags: %+v", sum)
	}
}
