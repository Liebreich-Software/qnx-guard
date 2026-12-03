package slog

import (
	"testing"

	"github.com/qnx-guard/qnx-guard/internal/model"
)

func TestSlog2ThreadIDAndSeverityFlagFormats(t *testing.T) {
	p := writeTempLog(t, `
Dec 21 21:12:00.029 secpol.1 default* 1 0 SLOG2_ERROR secpol: violation on /dev/mem
Dec 21 21:12:00.100 procnto.1 fault 2 11 SLOG2_CRITICAL stack smashing detected in can_rx
Dec 21 21:12:00.200 procnto.1 vmm 1 0 SLOG2_WARNING ASLR disabled
Dec 21 21:12:00.300 tracelogger.99 trace 3 0 interrupt latency exceeded 250us
`)
	sum, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 4 || sum.TotalLines != 4 {
		t.Fatalf("expected 4 findings across 4 lines, got %d/%d", len(ff), sum.TotalLines)
	}
}

func TestSlog2SecpolPushFailureDetected(t *testing.T) {
	p := writeTempLog(t, `Dec 03 10:00:00.001 secpolpush.4098 error* 2 secpolpush failed: EACCES`)
	sum, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if sum.SecpolDenials != 1 || !hasRule(ff, "QNX8-LOG-001") {
		t.Fatalf("expected QNX8-LOG-001 for secpolpush failure")
	}
}

func TestSlog2IoPktDeprecationLoggedAsMigration(t *testing.T) {
	p := writeTempLog(t, `Dec 03 10:00:01.000 startup.2 boot 0 io-pkt-v6-hc: not found on QNX 8.0`)
	sum, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if sum.MigrationErrors != 1 || !hasRule(ff, "QNX8-LOG-003") {
		t.Fatalf("expected migration error count=1 and QNX8-LOG-003")
	}
}
