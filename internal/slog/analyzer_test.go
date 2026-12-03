package slog

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/qnx-guard/qnx-guard/internal/model"
)

func writeTempLog(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "slog2.log")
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

func TestSlog2AllAnomalyClasses(t *testing.T) {
	p := writeTempLog(t, `
Dec 21 21:12:00.029 secpol.1 default* 0 secpol: ability mem_phys denied (EPERM) for sensor_gw
4511797920.045 procnto.1 fault 11 Process diag terminated with SIGSEGV
Dec 21 21:12:01.001 qconn.4102 default* 0 qconn started listening on port 8000
Dec 21 21:12:01.200 startup.2 boot 0 sched_aps: not supported on QNX OS 8.0
Dec 21 21:12:02.010 tracelogger.5000 trace 0 WARNING: priority inversion detected (dropped events=4)
`)
	sum, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if sum.SecpolDenials != 1 || sum.ProcntoFaults != 1 || sum.MigrationErrors != 1 || sum.RuntimeWarnings != 1 || sum.TraceAnomalies != 1 {
		t.Fatalf("unexpected slog summary counts: %+v", sum)
	}
	for _, want := range []string{"QNX8-LOG-001", "QNX8-LOG-002", "QNX8-LOG-003", "QNX8-LOG-004"} {
		if !hasRule(ff, want) {
			t.Fatalf("expected rule %s", want)
		}
	}
}

func TestCleanSlog2ZeroFindings(t *testing.T) {
	p := writeTempLog(t, `
Dec 03 14:15:01.008 procnto.1 default* 0 QNX OS 8.0.0 aarch64le booting
Dec 03 14:15:01.042 secpol.1 default* 0 Security policy loaded successfully
Dec 03 14:15:01.140 io-sock.4104 default* 0 vtnet0 link up
`)
	sum, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if sum.TotalLines != 3 || len(ff) != 0 {
		t.Fatalf("expected 3 lines and 0 findings, got lines=%d findings=%+v", sum.TotalLines, ff)
	}
}
