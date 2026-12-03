package secpol

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/qnx-guard/qnx-guard/internal/model"
)

func writeTempPol(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.secpol")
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

func TestDangerousAbilitiesAndSubrangeChecks(t *testing.T) {
	p := writeTempPol(t, `
type app_t;
allow app_t self:ability { nonroot able_priv mem_phys setuid aps_root channel_connect };
`)
	g, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"QNX8-POL-001", "QNX8-POL-003", "QNX8-POL-005", "QNX8-POL-006"} {
		if !hasRule(ff, want) {
			t.Fatalf("expected rule %s, got %+v", want, ff)
		}
	}
	if len(g.Types) != 1 || g.Types[0] != "app_t" {
		t.Fatalf("unexpected types: %+v", g.Types)
	}
}

func TestScopedAbilitiesPassCleanly(t *testing.T) {
	p := writeTempPol(t, `
type init_t;
type drv_t;
type slogger2_t;
allow init_t self:ability { mac_policy };
allow drv_t self:ability { nonroot mem_phys:0x12000000-0x12001000 setuid:100-110 };
allow_attach drv_t /dev/can0;
allow drv_t slogger2_t:channel connect;
`)
	g, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 0 {
		t.Fatalf("expected 0 findings for properly scoped policy, got %+v", ff)
	}
	if len(g.ChannelEdges) != 1 || g.ChannelEdges[0].Source != "drv_t" || g.ChannelEdges[0].Target != "slogger2_t" {
		t.Fatalf("unexpected channel edges: %+v", g.ChannelEdges)
	}
	if len(g.AttachEdges) != 1 || g.AttachEdges[0].PathPattern != "/dev/can0" {
		t.Fatalf("unexpected attach edges: %+v", g.AttachEdges)
	}
}

func TestSetuidSubrangeIncludingRootFlagged(t *testing.T) {
	p := writeTempPol(t, `
type app_t;
allow app_t self:ability { setuid:0-500 };
`)
	_, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(ff, "QNX8-POL-003") {
		t.Fatalf("expected QNX8-POL-003 when setuid range includes UID 0")
	}
}

func TestWildcardAttachAndLinkFlagged(t *testing.T) {
	p := writeTempPol(t, `
type bad_t;
allow_attach bad_t /;
allow_link bad_t /*;
allow_attach bad_t /dev/*;
`)
	_, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, f := range ff {
		if f.RuleID == "QNX8-POL-002" {
			count++
		}
	}
	if count != 3 {
		t.Fatalf("expected 3 QNX8-POL-002 findings, got %d", count)
	}
}

func TestUndeclaredTypesFlagged(t *testing.T) {
	p := writeTempPol(t, `
type known_t;
allow known_t missing_t:channel connect;
allow_attach ghost_t /dev/ghost;
`)
	_, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, f := range ff {
		if f.RuleID == "QNX8-POL-004" {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("expected 2 QNX8-POL-004 findings, got %d", count)
	}
}

func TestMultilineStatementAndBraceList(t *testing.T) {
	p := writeTempPol(t, `
type svc_t;
type log_t;
allow svc_t self:ability {
    nonroot
    mem_phys:0x1000-0x2000
};
allow_attach svc_t { /dev/a /dev/b };
allow svc_t log_t:channel { connect };
`)
	g, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 0 {
		t.Fatalf("expected 0 findings, got %+v", ff)
	}
	if len(g.AttachEdges) != 2 {
		t.Fatalf("expected 2 attach edges from brace list, got %d", len(g.AttachEdges))
	}
}

func TestGenerateHardenedPolicyProducesCleanSecpol(t *testing.T) {
	services := []model.BuildService{
		{Binary: "slogger2", SecpolType: "slogger2_t"},
		{Binary: "io-sock", SecpolType: "io_sock_t"},
		{Binary: "sensor_gateway"},
	}
	generated := GenerateHardenedPolicy(services)
	p := writeTempPol(t, generated)
	g, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 0 {
		t.Fatalf("generated hardened policy should have 0 findings, got %+v\nPolicy:\n%s", ff, generated)
	}
	if len(g.Types) < 4 {
		t.Fatalf("expected >=4 types in generated policy, got %d", len(g.Types))
	}
}
