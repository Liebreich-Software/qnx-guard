package buildfile

import (
	"testing"

	"github.com/qnx-guard/qnx-guard/internal/model"
)

func TestEdgeCasesBuildfile(t *testing.T) {
	cases := []struct {
		name     string
		content  string
		opts     model.AuditOptions
		wantRule string
		wantZero bool
	}{
		{
			name: "space_separated_m_flag_disables_aslr",
			content: `
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp -m ~r
}`,
			opts:     model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd},
			wantRule: "QNX8-BLD-001",
		},
		{
			name: "missing_guard_pages_low_finding",
			content: `
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp -mr
}`,
			opts:     model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd},
			wantRule: "QNX8-BLD-008",
		},
		{
			name: "symbolic_sgid_bit_flagged",
			content: `[uid=0 gid=0 perms=g+s] /proc/boot/tool=tool`,
			opts:     model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd},
			wantRule: "QNX8-BLD-005",
		},
		{
			name: "symbolic_other_write_flagged",
			content: `[uid=0 gid=0 perms=o+w] /proc/boot/cfg=cfg`,
			opts:     model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd},
			wantRule: "QNX8-BLD-004",
		},
		{
			name: "native_dash_U_nonroot_accepted",
			content: `
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp -mrg
}
[+script] .script = {
    secpolpush
    on -T slogger2_t slogger2 -U 20:20
}`,
			opts:     model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd},
			wantZero: true,
		},
		{
			name: "on_dash_u_zero_still_flagged_as_root",
			content: `
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp -mrg
}
[+script] .script = {
    secpolpush
    on -T slogger2_t -u 0:0 slogger2
}`,
			opts:     model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd},
			wantRule: "QNX8-BLD-007",
		},
		{
			name: "qnx71_valid_aps_budget_under_100_passes_aps_rule",
			content: `
[virtual=x86_64,bios] .bootstrap = {
    [module=aps] procnto-smp -mrg
}
[+script] .script = {
    secpolpush
    sched_aps CONTROL 40 5
    sched_aps IO 30 5
    on -T slogger2_t -u 20:20 slogger2
}`,
			opts:     model.AuditOptions{Target: model.TargetQNX71, Profile: model.ProfileProd},
			wantZero: true,
		},
		{
			name: "inline_comment_after_space_stripped",
			content: `
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp -mrg # qconn not here
}
[+script] .script = {
    secpolpush # activate policy
    on -T slogger2_t -u 20:20 slogger2 # safe logger
}`,
			opts:     model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd},
			wantZero: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeTempBuild(t, tc.content)
			_, ff, err := AnalyzeFile(p, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantZero && len(ff) != 0 {
				t.Fatalf("expected 0 findings, got %+v", ff)
			}
			if tc.wantRule != "" && !hasRule(ff, tc.wantRule) {
				t.Fatalf("expected rule %s, got %+v", tc.wantRule, ff)
			}
		})
	}
}
