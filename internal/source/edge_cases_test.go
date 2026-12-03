package source

import (
	"testing"

	"github.com/qnx-guard/qnx-guard/internal/model"
)

func TestUnsafeStringFunctionsVariants(t *testing.T) {
	for _, fn := range []string{`gets(buf);`, `sprintf(buf, "%s", x);`, `strcat(buf, x);`, `vsprintf(buf, fmt, ap);`} {
		t.Run(fn, func(t *testing.T) {
			p := writeTempC(t, "void f(void) { "+fn+" }\n")
			ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
			if err != nil {
				t.Fatal(err)
			}
			if !hasRule(ff, "QNX8-SRC-003") {
				t.Fatalf("expected QNX8-SRC-003 for %s", fn)
			}
		})
	}
}

func TestProcmgrAbilityUnlockedFlagged(t *testing.T) {
	p := writeTempC(t, `void init(void) { procmgr_ability(0, PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PATHSPACE, PROCMGR_AID_EOL); }`)
	ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(ff, "QNX8-SRC-002") {
		t.Fatalf("expected QNX8-SRC-002 when PROCMGR_AOP_LOCK is omitted")
	}
}

func TestResmgrScopedAttachAndNonExecMmapPass(t *testing.T) {
	p := writeTempC(t, `
void ok(void) {
    resmgr_attach(dpp, &attr, "/dev/sensor/lidar", _FTYPE_ANY, 0, &cf, &iof, &a);
    mmap_device_memory(NULL, 4096, PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, 0x12000000);
}
`)
	ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 0 {
		t.Fatalf("expected 0 findings on scoped resmgr_attach and non-exec mmap, got %+v", ff)
	}
}
