package buildfile

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/qnx-guard/qnx-guard/internal/model"
	"github.com/qnx-guard/qnx-guard/internal/rules"
)

var (
	reBracketBlock  = regexp.MustCompile(`\[([^\]]+)\]`)
	reSpaceAroundEq = regexp.MustCompile(`\b(uid|gid|perms|module|type|data|virtual|search|autolink|followlink)\s*=\s+|\b(uid|gid|perms|module|type|data|virtual|search|autolink|followlink)\s+=`)
	reProcnto       = regexp.MustCompile(`\b(procnto(?:-[a-zA-Z0-9_-]+)?)\b(.*)$`)
	reSchedAPS      = regexp.MustCompile(`\bsched_aps\s+(\S+)\s+(\d+)`)
	reOnT           = regexp.MustCompile(`(?:^|\s)-T\s+([A-Za-z0-9_.-]+)`)
	reOnU           = regexp.MustCompile(`(?:^|\s)-(?:u|U)\s+([A-Za-z0-9_.:-]+)`)
)

// nonDaemonCmds are standard boot script shell builtins or one-shot utilities that do not represent persistent daemons.
var nonDaemonCmds = map[string]bool{
	"display_msg": true, "echo": true, "waitfor": true, "reopen": true,
	"procmgr_symlink": true, "ln": true, "mkdir": true, "chmod": true,
	"chown": true, "mount": true, "umount": true, "ifconfig": true,
	"route": true, "sysctl": true, "secpolpush": true, "export": true,
	"PATH": true, "LD_LIBRARY_PATH": true, "set": true, "sleep": true,
	"sched_aps": true, "slay": true, "uname": true, "hostname": true,
	"date": true, "cat": true, "ls": true, "sh": true, "ksh": true,
	"fesh": true, "esh": true, "seedres": true, "pci-server": false,
}

// AnalyzeFile parses and audits a QNX mkifs .build file.
func AnalyzeFile(path string, opts model.AuditOptions) (model.BuildfileSummary, []model.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return model.BuildfileSummary{}, nil, err
	}
	defer f.Close()

	summary := model.BuildfileSummary{
		File:        path,
		ASLREnabled: true, // QNX OS 8.0 default is -mr (ASLR enabled)
	}
	var findings []model.Finding

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	inBootstrap := false
	inScript := false
	braceDepth := 0
	slogger2Seen := false
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		// Strip trailing comments (QNX mkifs requires space before '#')
		code := stripComment(trimmed)
		if code == "" {
			continue
		}

		// Check mkifs attribute syntax errors (outside script/bootstrap braces or on attribute header lines)
		if !inScript && !inBootstrap {
			checkMkifsSyntax(path, lineNum, code, &findings)
			checkAttributeSecurity(path, lineNum, code, &findings)
		}

		// Detect .bootstrap block start
		if strings.Contains(code, ".bootstrap") && strings.Contains(code, "{") {
			inBootstrap = true
			braceDepth = strings.Count(code, "{") - strings.Count(code, "}")
			if braceDepth <= 0 {
				inBootstrap = false
			}
			continue
		}

		// Detect [+script] or .script block start
		if (strings.Contains(code, "+script") || strings.Contains(code, ".script")) && strings.Contains(code, "{") {
			inScript = true
			braceDepth = strings.Count(code, "{") - strings.Count(code, "}")
			if braceDepth <= 0 {
				inScript = false
			}
			continue
		}

		// Track brace depth inside .bootstrap or .script
		if inBootstrap || inScript {
			braceDepth += strings.Count(code, "{") - strings.Count(code, "}")
		}

		// --- Inside .bootstrap ---
		if inBootstrap {
			if strings.Contains(code, "module=aps") {
				summary.UsesLegacyAPS = true
				if opts.Target == model.TargetQNX80 {
					findings = append(findings, rules.NewFinding(
						"QNX8-MIG-001", path, lineNum, code,
						"Buildfile binds '[module=aps]' to procnto, but Adaptive Partitioning Scheduler (APS) was discontinued and removed in QNX OS 8.0.",
					))
				}
			}

			if m := reProcnto.FindStringSubmatch(code); len(m) >= 2 {
				summary.KernelBinary = m[1]
				summary.ProcntoFlags = strings.TrimSpace(m[2])
				analyzeProcntoLine(path, lineNum, code, m[1], summary.ProcntoFlags, opts, &summary, &findings)
			}

			if braceDepth <= 0 {
				inBootstrap = false
			}
			continue
		}

		// --- Inside [+script] ---
		if inScript {
			if code != "}" {
				analyzeScriptLine(path, lineNum, code, opts, &summary, &findings, &slogger2Seen)
			}
			if braceDepth <= 0 {
				inScript = false
			}
			continue
		}

		// --- File list section (outside .bootstrap / .script) ---
		lower := strings.ToLower(code)
		if strings.Contains(lower, "secpol.bin") {
			summary.HasSecpolBin = true
		}
		if strings.Contains(lower, "io-pkt") {
			summary.UsesLegacyIoPkt = true
			if opts.Target == model.TargetQNX80 {
				findings = append(findings, rules.NewFinding(
					"QNX8-MIG-002", path, lineNum, code,
					"IFS packages legacy 'io-pkt' binary; QNX SDP 8.0 replaced io-pkt with 'io-sock'.",
				))
			}
		}
		if strings.Contains(lower, "io-sock") {
			summary.UsesIoSock = true
		}
		if strings.Contains(lower, "qconn") && opts.Profile == model.ProfileProd {
			summary.HasQconn = true
			findings = append(findings, rules.NewFinding(
				"QNX8-BLD-002", path, lineNum, code,
				"Remote debugging daemon 'qconn' is packaged into a production IFS buildfile.",
			))
		}
	}

	if err := scanner.Err(); err != nil {
		return summary, findings, err
	}

	// Post-scan buildfile checks
	if opts.Target == model.TargetQNX71 && summary.APSBudgetTotal > 100 {
		findings = append(findings, rules.NewFinding(
			"QNX7-APS-001", path, 1,
			fmt.Sprintf("total APS CPU budget = %d%%", summary.APSBudgetTotal),
			fmt.Sprintf("Sum of sched_aps partition budgets is %d%% (> 100%%), which fails APS initialization.", summary.APSBudgetTotal),
		))
	}

	if len(summary.Services) > 0 && !slogger2Seen {
		findings = append(findings, rules.NewFinding(
			"QNX8-BLD-010", path, 1, "slogger2 absent from [+script]",
			"No 'slogger2' instance is started in [+script]; system and secpol runtime logs will not be captured.",
		))
	}

	return summary, findings, nil
}

func stripComment(line string) string {
	// QNX mkifs comments start at '#' preceded by whitespace or line start.
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func checkMkifsSyntax(path string, lineNum int, code string, findings *[]model.Finding) {
	blocks := reBracketBlock.FindAllString(code, -1)
	if len(blocks) > 1 {
		*findings = append(*findings, rules.NewFinding(
			"QNX8-BLD-009", path, lineNum, code,
			"Multiple '[...]' attribute blocks on a single line are invalid in QNX mkifs; combine attributes into one '[...]' block.",
		))
	}
	for _, b := range blocks {
		if reSpaceAroundEq.MatchString(b) {
			*findings = append(*findings, rules.NewFinding(
				"QNX8-BLD-009", path, lineNum, code,
				"Spaces around '=' inside mkifs attribute block are invalid (e.g., use '[uid=0]' instead of '[uid = 0]').",
			))
		}
	}
}

func checkAttributeSecurity(path string, lineNum int, code string, findings *[]model.Finding) {
	blocks := reBracketBlock.FindAllStringSubmatch(code, -1)
	for _, b := range blocks {
		attrs := strings.Fields(b[1])
		for _, attr := range attrs {
			if !strings.HasPrefix(attr, "perms=") {
				continue
			}
			val := strings.TrimPrefix(attr, "perms=")
			checkPermsValue(path, lineNum, code, val, findings)
		}
	}
}

func checkPermsValue(path string, lineNum int, code, val string, findings *[]model.Finding) {
	if val == "*" || val == "" {
		return
	}
	// Octal permissions check
	if octal, err := strconv.ParseUint(val, 8, 32); err == nil {
		if octal&0o002 != 0 {
			*findings = append(*findings, rules.NewFinding(
				"QNX8-BLD-004", path, lineNum, code,
				fmt.Sprintf("IFS entry grants world-writable permissions (perms=%s).", val),
			))
		}
		if octal&0o6000 != 0 {
			*findings = append(*findings, rules.NewFinding(
				"QNX8-BLD-005", path, lineNum, code,
				fmt.Sprintf("IFS entry sets SUID/SGID mode bit (perms=%s).", val),
			))
		}
		return
	}
	// Symbolic permissions check (e.g., a+rwx, o+w, u+s, g+s)
	parts := strings.Split(val, ",")
	for _, p := range parts {
		if strings.Contains(p, "+") || strings.Contains(p, "=") {
			opIdx := strings.IndexAny(p, "+=")
			who := p[:opIdx]
			perm := p[opIdx+1:]
			if (who == "" || strings.ContainsAny(who, "ao")) && strings.Contains(perm, "w") {
				*findings = append(*findings, rules.NewFinding(
					"QNX8-BLD-004", path, lineNum, code,
					fmt.Sprintf("IFS entry grants world-writable symbolic permissions (perms=%s).", val),
				))
			}
			if strings.Contains(perm, "s") {
				*findings = append(*findings, rules.NewFinding(
					"QNX8-BLD-005", path, lineNum, code,
					fmt.Sprintf("IFS entry grants SUID/SGID symbolic bit (perms=%s).", val),
				))
			}
		}
	}
}

func analyzeProcntoLine(path string, lineNum int, code, kernelBin, flags string, opts model.AuditOptions, summary *model.BuildfileSummary, findings *[]model.Finding) {
	if opts.Profile == model.ProfileProd && strings.Contains(kernelBin, "-instr") {
		*findings = append(*findings, rules.NewFinding(
			"QNX8-BLD-003", path, lineNum, code,
			fmt.Sprintf("Instrumented microkernel '%s' is configured in a production profile.", kernelBin),
		))
	}

	tokens := strings.Fields(flags)
	var mOpts []string
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "-U" {
			summary.PACFlagEnabled = true
		}
		if tok == "-m" && i+1 < len(tokens) {
			mOpts = append(mOpts, tokens[i+1])
			i++
		} else if strings.HasPrefix(tok, "-m") && len(tok) > 2 {
			mOpts = append(mOpts, tok[2:])
		}
	}

	if len(mOpts) > 1 {
		*findings = append(*findings, rules.NewFinding(
			"QNX8-BLD-011", path, lineNum, code,
			fmt.Sprintf("procnto specifies %d separate -m options (%s); QNX ignores all but the last '-m%s'.", len(mOpts), strings.Join(mOpts, ", "), mOpts[len(mOpts)-1]),
		))
	}

	// QNX semantics: only the LAST -m option takes effect!
	effectiveM := ""
	if len(mOpts) > 0 {
		effectiveM = mOpts[len(mOpts)-1]
	}

	aslrDisabled := false
	guardEnabled := false
	for i := 0; i < len(effectiveM); i++ {
		if effectiveM[i] == '~' && i+1 < len(effectiveM) {
			switch effectiveM[i+1] {
			case 'r':
				aslrDisabled = true
			case 'g':
				guardEnabled = false
			}
			i++
		} else {
			switch effectiveM[i] {
			case 'r':
				aslrDisabled = false
			case 'g':
				guardEnabled = true
			}
		}
	}

	summary.ASLREnabled = !aslrDisabled
	summary.GuardPages = guardEnabled

	if aslrDisabled {
		*findings = append(*findings, rules.NewFinding(
			"QNX8-BLD-001", path, lineNum, code,
			fmt.Sprintf("Effective procnto memory option '-m%s' disables ASLR (~r).", effectiveM),
		))
	}
	if opts.Profile == model.ProfileProd && !guardEnabled {
		*findings = append(*findings, rules.NewFinding(
			"QNX8-BLD-008", path, lineNum, code,
			"procnto does not enable shared-memory guard pages ('-mg').",
		))
	}
}

func analyzeScriptLine(path string, lineNum int, code string, opts model.AuditOptions, summary *model.BuildfileSummary, findings *[]model.Finding, slogger2Seen *bool) {
	// Skip variable assignments
	if strings.Contains(code, "=") && !strings.HasPrefix(code, "on ") && !strings.Contains(code, " ") {
		return
	}

	// Detect secpolpush
	fields := strings.Fields(code)
	if len(fields) == 0 {
		return
	}
	first := filepath.Base(fields[0])
	if first == "secpolpush" {
		summary.HasSecpolPush = true
		summary.SecpolPushLine = lineNum
		return
	}

	// Detect legacy APS commands in [+script]
	if first == "sched_aps" {
		summary.UsesLegacyAPS = true
		if m := reSchedAPS.FindStringSubmatch(code); len(m) == 3 {
			if pct, err := strconv.Atoi(m[2]); err == nil {
				summary.APSBudgetTotal += pct
			}
		}
		if opts.Target == model.TargetQNX80 {
			*findings = append(*findings, rules.NewFinding(
				"QNX8-MIG-001", path, lineNum, code,
				"Boot script calls 'sched_aps', which is discontinued and absent in QNX OS 8.0.",
			))
		}
		return
	}

	if strings.Contains(code, "aps=") && opts.Target == model.TargetQNX80 {
		summary.UsesLegacyAPS = true
		*findings = append(*findings, rules.NewFinding(
			"QNX8-MIG-001", path, lineNum, code,
			"Boot script launches a process with legacy 'on -X aps=...' (APS removed in QNX OS 8.0).",
		))
	}

	// Detect legacy io-pkt
	if strings.Contains(code, "io-pkt") {
		summary.UsesLegacyIoPkt = true
		if opts.Target == model.TargetQNX80 {
			*findings = append(*findings, rules.NewFinding(
				"QNX8-MIG-002", path, lineNum, code,
				"Boot script launches deprecated 'io-pkt'; QNX SDP 8.0 requires 'io-sock'.",
			))
		}
	}
	if strings.Contains(code, "io-sock") {
		summary.UsesIoSock = true
	}

	// Detect qconn in prod
	if strings.Contains(code, "qconn") {
		summary.HasQconn = true
		if opts.Profile == model.ProfileProd {
			*findings = append(*findings, rules.NewFinding(
				"QNX8-BLD-002", path, lineNum, code,
				"Remote debug agent 'qconn' is started in [+script] under production profile.",
			))
		}
	}

	// Detect legacy slogger vs slogger2
	if strings.Contains(code, "slogger2") {
		*slogger2Seen = true
	} else if regexp.MustCompile(`\bslogger\b`).MatchString(code) {
		*findings = append(*findings, rules.NewFinding(
			"QNX8-MIG-003", path, lineNum, code,
			"Boot script launches legacy 'slogger' instead of 'slogger2'.",
		))
	}

	// Parse service / daemon launch (either via `on ... <bin>` or direct daemon launch)
	svc, isDaemon := parseServiceLaunch(path, lineNum, code, !summary.HasSecpolPush)
	if !isDaemon {
		return
	}
	summary.Services = append(summary.Services, svc)

	if !svc.UsesOnT {
		*findings = append(*findings, rules.NewFinding(
			"QNX8-BLD-006", path, lineNum, code,
			fmt.Sprintf("Persistent service '%s' is launched without 'on -T <secpol_type>'.", svc.Binary),
		))
	}
	if !svc.UsesOnU && !isExemptRootBootstrap(svc.Binary) {
		*findings = append(*findings, rules.NewFinding(
			"QNX8-BLD-007", path, lineNum, code,
			fmt.Sprintf("Persistent service '%s' runs as root (no non-root UID via 'on -u <uid>:<gid>' or '-U <uid>').", svc.Binary),
		))
	}
}

func isExemptRootBootstrap(bin string) bool {
	// Some low-level boot commands may still drop internally, but standard daemons like slogger2/io-sock/devc/etc. support -U or on -u.
	return bin == "secpolpush" || bin == "startup"
}

func parseServiceLaunch(path string, lineNum int, code string, beforePush bool) (model.BuildService, bool) {
	cleaned := strings.TrimRight(code, "&; \t")
	fields := strings.Fields(cleaned)
	if len(fields) == 0 {
		return model.BuildService{}, false
	}

	first := filepath.Base(fields[0])
	if strings.Contains(first, "=") || nonDaemonCmds[first] {
		return model.BuildService{}, false
	}

	svc := model.BuildService{
		Command:    code,
		Line:       lineNum,
		BeforePush: beforePush,
		File:       path,
	}

	if first == "on" {
		if m := reOnT.FindStringSubmatch(cleaned); len(m) == 2 {
			svc.UsesOnT = true
			svc.SecpolType = m[1]
		}
		if m := reOnU.FindStringSubmatch(cleaned); len(m) == 2 {
			if m[1] != "0" && m[1] != "0:0" && m[1] != "root" {
				svc.UsesOnU = true
				svc.RunUID = m[1]
			}
		}
		// Extract the actual binary invoked by `on`
		svc.Binary = extractBinaryAfterOn(fields[1:])
		if svc.Binary == "" || nonDaemonCmds[svc.Binary] {
			return model.BuildService{}, false
		}
		return svc, true
	}

	// Direct launch without `on`
	svc.Binary = first
	if m := reOnU.FindStringSubmatch(cleaned); len(m) == 2 {
		if m[1] != "0" && m[1] != "0:0" && m[1] != "root" {
			svc.UsesOnU = true
			svc.RunUID = m[1]
		}
	}
	return svc, true
}

func extractBinaryAfterOn(args []string) string {
	// `on` flags that consume a following argument: -T, -u, -p, -C, -R, -X, -A, -d, -W, -w, -f, -n, -r, -t
	argFlags := map[string]bool{
		"-T": true, "-u": true, "-U": true, "-p": true, "-C": true,
		"-R": true, "-X": true, "-A": true, "-W": true, "-w": true,
		"-f": true, "-n": true, "-r": true, "-t": true, "-s": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" && i+1 < len(args) {
			return filepath.Base(args[i+1])
		}
		if strings.HasPrefix(a, "-") {
			if argFlags[a] {
				i++ // skip option value
			}
			continue
		}
		if strings.Contains(a, "=") {
			continue
		}
		return filepath.Base(a)
	}
	return ""
}
