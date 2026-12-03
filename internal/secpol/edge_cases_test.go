package secpol

import (
	"testing"

	"github.com/qnx-guard/qnx-guard/internal/model"
)

func TestAttributeAndCustomAbilityDeclarations(t *testing.T) {
	p := writeTempPol(t, `
attribute net_domain;
ability network/bind/privport;
type io_sock_t, net_domain;
allow io_sock_t self:ability { nonroot network/bind/privport };
`)
	g, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 0 {
		t.Fatalf("expected 0 findings, got %+v", ff)
	}
	if len(g.Attributes) != 1 || g.Attributes[0] != "net_domain" {
		t.Fatalf("expected attribute net_domain, got %+v", g.Attributes)
	}
}

func TestAllowAttachWithChannelType(t *testing.T) {
	p := writeTempPol(t, `
type srv_t;
type cli_t;
allow_attach srv_t /dev/can0 can_chan_t;
allow cli_t can_chan_t:channel connect;
`)
	g, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 0 {
		t.Fatalf("expected 0 findings with channel_type, got %+v", ff)
	}
	if len(g.AttachEdges) != 1 || g.AttachEdges[0].ChannelType != "can_chan_t" {
		t.Fatalf("expected channel_type can_chan_t, got %+v", g.AttachEdges)
	}
}

func TestMacPolicyAllowedOnlyOnInitType(t *testing.T) {
	p := writeTempPol(t, `
type init_t;
type rogue_t;
allow init_t self:ability { mac_policy };
allow rogue_t self:ability { mac_policy };
`)
	_, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	if len(ff) != 1 || ff[0].RuleID != "QNX8-POL-001" {
		t.Fatalf("expected exactly 1 QNX8-POL-001 on rogue_t only, got %+v", ff)
	}
}

func TestUnscopedChrootAndSpawnSetuidFlagged(t *testing.T) {
	p := writeTempPol(t, `
type svc_t;
allow svc_t self:ability { chroot spawn_setuid };
`)
	_, ff, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, f := range ff {
		if f.RuleID == "QNX8-POL-003" {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("expected 2 QNX8-POL-003 findings, got %d", count)
	}
}

func TestAPSRootAllowedOnQNX71Target(t *testing.T) {
	p := writeTempPol(t, `
type sched_t;
allow sched_t self:ability { aps_root };
`)
	_, ff71, err := AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX71})
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(ff71, "QNX8-POL-005") {
		t.Fatalf("did not expect QNX8-POL-005 on qnx71 target")
	}
}
