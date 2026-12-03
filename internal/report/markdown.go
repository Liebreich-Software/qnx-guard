package report

import (
	"fmt"
	"strings"

	"github.com/qnx-guard/qnx-guard/internal/model"
)

// RenderMarkdown creates a release/PR compliance audit report in GitHub-Flavored Markdown.
func RenderMarkdown(rep model.AuditReport) string {
	var b strings.Builder

	b.WriteString("# QNX-Guard Safety & Security Compliance Report\n\n")
	b.WriteString(fmt.Sprintf("- **Target:** `%s` (`%s` / `%s` profile)\n", rep.TargetPath, rep.TargetOS, rep.Profile))
	b.WriteString(fmt.Sprintf("- **Readiness Score:** **%d / 100** (Grade **%s**)\n", rep.Score, rep.Grade))
	b.WriteString(fmt.Sprintf("- **Artifacts Analyzed:** %d (`%d` buildfiles, `%d` secpol files, `%d` ELF binaries, `%d` log files)\n",
		rep.ArtifactsCount, len(rep.Buildfiles), len(rep.Secpol.Files), len(rep.ELFBinaries), len(rep.Slog.Files)))
	b.WriteString(fmt.Sprintf("- **Findings:** `%d` Critical · `%d` High · `%d` Medium · `%d` Low\n\n",
		rep.Summary[model.SeverityCritical], rep.Summary[model.SeverityHigh],
		rep.Summary[model.SeverityMedium], rep.Summary[model.SeverityLow]))

	b.WriteString("## Regulatory Compliance Readiness\n\n")
	b.WriteString("| Standard | Status | Readiness | Critical | High | Medium | Low |\n")
	b.WriteString("|---|---|---:|---:|---:|---:|---:|\n")
	for _, s := range rep.Standards {
		status := "PASS"
		if !s.Passed {
			status = "FAIL"
		}
		b.WriteString(fmt.Sprintf("| %s | **%s** | %d%% | %d | %d | %d | %d |\n",
			s.Standard, status, s.Readiness, s.Critical, s.High, s.Medium, s.Low))
	}
	b.WriteString("\n")

	if len(rep.ELFBinaries) > 0 {
		b.WriteString("## ELF Binary Hardening Matrix (`qchecksec`-compatible)\n\n")
		b.WriteString("| Binary | Arch | PIE | RELRO | NX | QNT_STACK | Canary | Fortify | PAC |\n")
		b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
		for _, e := range rep.ELFBinaries {
			qnt := "N/A"
			if e.QNTStackPresent {
				if e.QNTStackNoExec {
					qnt = "NX (ok)"
				} else {
					qnt = "EXEC (FAIL)"
				}
			}
			b.WriteString(fmt.Sprintf("| `%s` | %s | %s | %s | %s | %s | %s | %s | %s |\n",
				e.File, e.Machine, yn(e.PIE), e.RELRO, yn(e.NX), qnt, yn(e.StackCanary), yn(e.Fortify), yn(e.AArch64PAC)))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Findings Detail\n\n")
	if len(rep.Findings) == 0 {
		b.WriteString("No security, safety, or QNX 8.0 migration findings detected. Image meets target policy.\n")
		return b.String()
	}

	b.WriteString("| Severity | Rule | Location | Title | Remediation |\n")
	b.WriteString("|---|---|---|---|---|\n")
	for _, f := range rep.Findings {
		loc := fmt.Sprintf("`%s`", f.File)
		if f.Line > 0 {
			loc = fmt.Sprintf("`%s:%d`", f.File, f.Line)
		}
		b.WriteString(fmt.Sprintf("| **%s** | `%s` | %s | %s | %s |\n",
			f.Severity, f.RuleID, loc, escapePipe(f.Title), escapePipe(f.Remediation)))
	}

	return b.String()
}

func yn(v bool) string {
	if v {
		return "YES"
	}
	return "NO"
}

func escapePipe(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}
