package source

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/qnx-guard/qnx-guard/internal/model"
	"github.com/qnx-guard/qnx-guard/internal/rules"
)

var (
	reThreadCtlIO      = regexp.MustCompile(`\bThreadCtl\s*\(\s*_NTO_TCTL_IO\b`)
	reProcmgrAbility   = regexp.MustCompile(`\bprocmgr_ability\s*\(`)
	reDangerousAid     = regexp.MustCompile(`\bPROCMGR_AID_(ABLE_PRIV|XPROCESS_ABLE|MAC_POLICY|IO|INTERRUPT|REBOOT|PROT_EXEC|MEM_PHYS)\b`)
	reUnsafeC          = regexp.MustCompile(`\b(strcpy|strcat|gets|sprintf|vsprintf)\s*\(`)
	reLegacyAPS        = regexp.MustCompile(`\b(SCHED_APS_[A-Z0-9_]+|sched_aps_create_parms|sched_aps_join_parms)\b`)
	reResmgrRootAttach = regexp.MustCompile(`\bresmgr_attach\s*\([^;]*,\s*"/"\s*,`)
	reMmapDevExec      = regexp.MustCompile(`\bmmap_device_memory\s*\([^;]*PROT_EXEC`)
)

// AnalyzeFile scans QNX C/C++ source files for dangerous kernel/ability calls, unsafe memory APIs, and QNX 8.0 migration breaks.
func AnalyzeFile(path string, opts model.AuditOptions) ([]model.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var findings []model.Finding
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNum := 0
	inBlockComment := false
	for scanner.Scan() {
		lineNum++
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)

		// Basic C comment filtering
		if inBlockComment {
			if idx := strings.Index(trimmed, "*/"); idx >= 0 {
				inBlockComment = false
				trimmed = strings.TrimSpace(trimmed[idx+2:])
			} else {
				continue
			}
		}
		if strings.HasPrefix(trimmed, "/*") {
			if idx := strings.Index(trimmed, "*/"); idx >= 0 {
				trimmed = strings.TrimSpace(trimmed[idx+2:])
			} else {
				inBlockComment = true
				continue
			}
		}
		if idx := strings.Index(trimmed, "//"); idx >= 0 {
			trimmed = strings.TrimSpace(trimmed[:idx])
		}
		if trimmed == "" {
			continue
		}

		if reThreadCtlIO.MatchString(trimmed) {
			findings = append(findings, rules.NewFinding(
				"QNX8-SRC-001", path, lineNum, trimmed,
				"Source requests unrestricted hardware I/O privileges via ThreadCtl(_NTO_TCTL_IO).",
			))
		}

		if reProcmgrAbility.MatchString(trimmed) || reDangerousAid.MatchString(trimmed) {
			if m := reDangerousAid.FindString(trimmed); m != "" {
				findings = append(findings, rules.NewFinding(
					"QNX8-SRC-002", path, lineNum, trimmed,
					fmt.Sprintf("Source directly manipulates high-risk ability %s; manage via QNX 8.0 secpol instead.", m),
				))
			} else if reProcmgrAbility.MatchString(trimmed) && !strings.Contains(trimmed, "PROCMGR_AOP_LOCK") && !strings.Contains(trimmed, "PROCMGR_AOP_DENY") {
				findings = append(findings, rules.NewFinding(
					"QNX8-SRC-002", path, lineNum, trimmed,
					"procmgr_ability() call does not lock (PROCMGR_AOP_LOCK) or deny privileges; prefer static QNX 8.0 secpol rules.",
				))
			}
		}

		if m := reUnsafeC.FindStringSubmatch(trimmed); len(m) == 2 {
			findings = append(findings, rules.NewFinding(
				"QNX8-SRC-003", path, lineNum, trimmed,
				fmt.Sprintf("Unbounded C string function '%s()' exposes buffer overflow risk in QNX service.", m[1]),
			))
		}

		if opts.Target == model.TargetQNX80 && reLegacyAPS.MatchString(trimmed) {
			findings = append(findings, rules.NewFinding(
				"QNX8-SRC-004", path, lineNum, trimmed,
				"Source calls deprecated QNX 7.1 APS API (SCHED_APS_*), which was removed in QNX OS 8.0.",
			))
		}

		if reResmgrRootAttach.MatchString(trimmed) {
			findings = append(findings, rules.NewFinding(
				"QNX8-SRC-005", path, lineNum, trimmed,
				"resmgr_attach() registers directly at root pathname '/' instead of a scoped '/dev/<service>' mountpoint.",
			))
		}

		if reMmapDevExec.MatchString(trimmed) {
			findings = append(findings, rules.NewFinding(
				"QNX8-SRC-005", path, lineNum, trimmed,
				"mmap_device_memory() requests PROT_EXEC on MMIO memory, violating W^X hardware memory protection.",
			))
		}
	}

	if err := scanner.Err(); err != nil {
		return findings, err
	}
	return findings, nil
}
