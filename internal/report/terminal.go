package report

import (
	"fmt"
	"strings"

	"github.com/qnx-guard/qnx-guard/internal/model"
)

// RenderTerminal formats a clean, deterministic CLI audit summary.
func RenderTerminal(rep model.AuditReport) string {
	var b strings.Builder

	b.WriteString("========================================================================\n")
	b.WriteString(fmt.Sprintf("  QNX-GUARD v%s  |  QNX 8.0 Safety, Security & Migration Auditor\n", rep.ToolVersion))
	b.WriteString("========================================================================\n")
	b.WriteString(fmt.Sprintf("  Target   : %s  (OS: %s | Profile: %s)\n", rep.TargetPath, rep.TargetOS, rep.Profile))
	b.WriteString(fmt.Sprintf("  Artifacts: %d total (%d .build, %d .secpol, %d ELF, %d logs)\n",
		rep.ArtifactsCount, len(rep.Buildfiles), len(rep.Secpol.Files), len(rep.ELFBinaries), len(rep.Slog.Files)))
	b.WriteString(fmt.Sprintf("  Score    : %d/100  [Grade %s]\n", rep.Score, rep.Grade))
	b.WriteString(fmt.Sprintf("  Findings : %d CRITICAL | %d HIGH | %d MEDIUM | %d LOW\n",
		rep.Summary[model.SeverityCritical], rep.Summary[model.SeverityHigh],
		rep.Summary[model.SeverityMedium], rep.Summary[model.SeverityLow]))
	b.WriteString("------------------------------------------------------------------------\n")

	b.WriteString("  Compliance Matrix:\n")
	for _, s := range rep.Standards {
		badge := "[PASS]"
		if !s.Passed {
			badge = "[FAIL]"
		}
		b.WriteString(fmt.Sprintf("    %-14s %s  %3d%%  (crit=%d high=%d med=%d low=%d)\n",
			s.Standard, badge, s.Readiness, s.Critical, s.High, s.Medium, s.Low))
	}

	if len(rep.Secpol.Types) > 0 {
		b.WriteString("------------------------------------------------------------------------\n")
		b.WriteString(fmt.Sprintf("  Secpol Attack-Surface Graph: %d types | %d channel IPC edges | %d path binds | %d ability grants\n",
			len(rep.Secpol.Types), len(rep.Secpol.ChannelEdges), len(rep.Secpol.AttachEdges), len(rep.Secpol.AbilityGrants)))
	}

	if len(rep.Findings) > 0 {
		b.WriteString("------------------------------------------------------------------------\n")
		b.WriteString("  Findings:\n")
		for _, f := range rep.Findings {
			loc := f.File
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			b.WriteString(fmt.Sprintf("  [%-8s] %-12s %s\n", f.Severity, f.RuleID, loc))
			b.WriteString(fmt.Sprintf("             %s\n", f.Title))
			if f.Evidence != "" {
				b.WriteString(fmt.Sprintf("             Evidence: %s\n", truncate(f.Evidence, 96)))
			}
			b.WriteString(fmt.Sprintf("             Fix     : %s\n", f.Remediation))
		}
	} else {
		b.WriteString("------------------------------------------------------------------------\n")
		b.WriteString("  ALL CHECKS PASSED: Zero security, safety, or QNX 8.0 migration findings.\n")
	}
	b.WriteString("========================================================================\n")
	return b.String()
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
