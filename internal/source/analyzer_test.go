package source

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/qnx-guard/qnx-guard/internal/model"
)

func writeTempC(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "svc.c")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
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

func TestVulnerableQNXSourceDetection(t *testing.T) {
	p := writeTempC(t, `
#include <stdio.h>
void run(char *in) {
    char buf[32];
    strcpy(buf, in);
    ThreadCtl(_NTO_TCTL_IO, 0);
    procmgr_ability(0, PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_ABLE_PRIV, PROCMGR_AID_EOL);
    SchedCtl(SCHED_APS_JOIN_PARTITION, &p, sizeof(p));
    resmgr_attach(dpp, &attr, "/", _FTYPE_ANY, 0, &cf, &iof, &a);
    mmap_device_memory(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, 0, 0x12000000);
}
`)
	ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"QNX8-SRC-001", "QNX8-SRC-002", "QNX8-SRC-003", "QNX8-SRC-004", "QNX8-SRC-005"} {
		if !hasRule(ff, want) {
			t.Fatalf("expected rule %s, got %+v", want, ff)
		}
	}
}

func TestCommentsIgnoredAndCleanSourcePasses(t *testing.T) {
	p := writeTempC(t, `
#include <stdio.h>
/* strcpy(a, b); ThreadCtl(_NTO_TCTL_IO, 0); */
// resmgr_attach(dpp, &attr, "/", ...);
int main(void) {
    char buf[32];
    snprintf(buf, sizeof(buf), "safe");
    procmgr_ability(0, PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SPAWN, PROCMGR_AID_EOL);
    return 0;
}
`)
	ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 0 {
		t.Fatalf("expected 0 findings on clean C source, got %+v", ff)
	}
}

func TestLegacyAPSAllowedOnQNX71Target(t *testing.T) {
	p := writeTempC(t, `
void f(void) { SchedCtl(SCHED_APS_JOIN_PARTITION, &p, sizeof(p)); }
`)
	ff80, _ := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if !hasRule(ff80, "QNX8-SRC-004") {
		t.Fatalf("expected QNX8-SRC-004 on qnx80 target")
	}
	ff71, _ := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX71})
	if hasRule(ff71, "QNX8-SRC-004") {
		t.Fatalf("did not expect QNX8-SRC-004 on qnx71 target")
	}
}
