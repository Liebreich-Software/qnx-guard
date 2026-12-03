package slog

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
	// Matches standard slog2info formats:
	//   Dec 21 21:12:00.029 server_monitor.4104 events* 0 message...
	//   4511797920.029 procnto.1 1 0 message...
	reSlog2Date  = regexp.MustCompile(`^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\.\d+|\d+\.\d+)\s+([A-Za-z0-9_.-]+)\s+(\S+)\s+`)
	reSecpolDeny = regexp.MustCompile(`(?i)(secpol.*(?:denied|violation|fail|error|eperm|not allowed)|ability\s+.*denied|secpolpush.*(?:fail|error|no such)|procmgr_ability.*denied)`)
	reMemFault   = regexp.MustCompile(`(?i)(SIGSEGV|SIGABRT|SIGBUS|stack smashing detected|stack overflow|guard page|memory fault|process\s+\S+\s+terminated\s+.*signal\s+(?:11|6))`)
	reBootWarn   = regexp.MustCompile(`(?i)(qconn.*(?:started|listening|port\s+8000)|ASLR\s+disabled|io-pkt.*(?:not found|unsupported|deprecated)|sched_aps.*(?:not found|not supported|enotsup)|APS\s+not\s+supported)`)
	reTraceAnom  = regexp.MustCompile(`(?i)(priority\s+inversion|starvation|buffer\s+overflow|dropped\s+events|interrupt\s+latency\s+exceeded|KER_EXIT.*EPERM)`)
)

// AnalyzeFile parses QNX slog2info dumps, QEMU serial boot logs, and tracelogger/traceprinter outputs.
func AnalyzeFile(path string, opts model.AuditOptions) (model.SlogSummary, []model.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return model.SlogSummary{}, nil, err
	}
	defer f.Close()

	summary := model.SlogSummary{
		Files: []string{path},
	}
	var findings []model.Finding

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		summary.TotalLines++

		component := "runtime"
		if m := reSlog2Date.FindStringSubmatch(line); len(m) >= 2 {
			component = m[1]
		}

		if reSecpolDeny.MatchString(line) {
			summary.SecpolDenials++
			findings = append(findings, rules.NewFinding(
				"QNX8-LOG-001", path, lineNum, line,
				fmt.Sprintf("Security policy denial or secpolpush error logged by '%s'.", component),
			))
			continue
		}

		if reMemFault.MatchString(line) {
			summary.ProcntoFaults++
			findings = append(findings, rules.NewFinding(
				"QNX8-LOG-002", path, lineNum, line,
				fmt.Sprintf("Fatal memory/stack fault detected in runtime log (%s).", component),
			))
			continue
		}

		if reBootWarn.MatchString(line) {
			if strings.Contains(strings.ToLower(line), "io-pkt") || strings.Contains(strings.ToLower(line), "aps") {
				summary.MigrationErrors++
			} else {
				summary.RuntimeWarnings++
			}
			findings = append(findings, rules.NewFinding(
				"QNX8-LOG-003", path, lineNum, line,
				fmt.Sprintf("Runtime hardening or QNX 8.0 compatibility error in boot telemetry (%s).", component),
			))
			continue
		}

		if reTraceAnom.MatchString(line) {
			summary.TraceAnomalies++
			findings = append(findings, rules.NewFinding(
				"QNX8-LOG-004", path, lineNum, line,
				fmt.Sprintf("Real-time scheduling or trace anomaly detected (%s).", component),
			))
		}
	}

	if err := scanner.Err(); err != nil {
		return summary, findings, err
	}
	return summary, findings, nil
}
