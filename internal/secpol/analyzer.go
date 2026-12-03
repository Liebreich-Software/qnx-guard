package secpol

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/qnx-guard/qnx-guard/internal/model"
	"github.com/qnx-guard/qnx-guard/internal/rules"
)

// High-risk QNX PROCMGR_AID_* abilities (lowercase names as used in secpol language).
var criticalAbilities = map[string]bool{
	"able_priv":     true,
	"xprocess_able": true,
	"mac_policy":    true,
	"io":            true,
	"interrupt":     true,
	"reboot":        true,
	"prot_exec":     true,
	"mem_add":       true,
	"able_create":   true,
	"map_fixed":     true,
	"rsrcdbmgr":     true,
}

// Abilities that MUST be subrange-scoped (e.g., mem_phys:0x1200000-0x1210000, setuid:100-110).
var rangeRequiredAbilities = map[string]bool{
	"mem_phys":     true,
	"setuid":       true,
	"spawn_setuid": true,
	"setgid":       true,
	"spawn_setgid": true,
	"chroot":       true,
}

var (
	reTypeDecl      = regexp.MustCompile(`^type\s+([A-Za-z0-9_.-]+)(?:\s*,\s*([A-Za-z0-9_,.\s-]+))?\s*;`)
	reAttrDecl      = regexp.MustCompile(`^attribute\s+([A-Za-z0-9_.-]+)\s*;`)
	reAllowRule     = regexp.MustCompile(`^allow\s+([A-Za-z0-9_.*-]+)\s+([A-Za-z0-9_.*-]+)\s*:\s*([A-Za-z0-9_.-]+)\s+(\{[^}]*\}|[^;]+);`)
	reAllowAttach   = regexp.MustCompile(`^allow_attach\s+([A-Za-z0-9_.-]+)\s+(\{[^}]*\}|\S+)(?:\s+([A-Za-z0-9_.-]+))?\s*;`)
	reAllowLink     = regexp.MustCompile(`^allow_link\s+([A-Za-z0-9_.-]+)\s+(\{[^}]*\}|\S+)\s*;`)
	reAbilityDecl   = regexp.MustCompile(`^ability\s+([A-Za-z0-9_./-]+)\s*;`)
)

// AnalyzeFile parses and audits a QNX 8.0 security policy text file (.secpol / .pol / secpol.txt).
func AnalyzeFile(path string, opts model.AuditOptions) (model.SecpolGraph, []model.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return model.SecpolGraph{}, nil, err
	}
	defer f.Close()

	graph := model.SecpolGraph{
		Files: []string{path},
	}
	var findings []model.Finding

	declared := map[string]bool{
		"self": true,
		"*":    true,
	}
	typeSet := map[string]bool{}
	attrSet := map[string]bool{}

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNum := 0
	var stmtBuf strings.Builder
	stmtStartLine := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}

		if stmtBuf.Len() == 0 {
			stmtStartLine = lineNum
		} else {
			stmtBuf.WriteByte(' ')
		}
		stmtBuf.WriteString(line)

		if !strings.Contains(line, ";") {
			continue
		}

		// Split in case multiple statements share one line
		raw := stmtBuf.String()
		stmtBuf.Reset()
		parts := strings.Split(raw, ";")
		for idx, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			// Keep trailing remainder if no semicolon at end
			if idx == len(parts)-1 && !strings.HasSuffix(strings.TrimSpace(raw), ";") {
				stmtBuf.WriteString(p)
				stmtStartLine = lineNum
				continue
			}
			stmt := p + ";"
			processStatement(path, stmtStartLine, stmt, opts, declared, typeSet, attrSet, &graph, &findings)
		}
	}

	if err := scanner.Err(); err != nil {
		return graph, findings, err
	}

	for t := range typeSet {
		graph.Types = append(graph.Types, t)
	}
	sort.Strings(graph.Types)
	for a := range attrSet {
		graph.Attributes = append(graph.Attributes, a)
	}
	sort.Strings(graph.Attributes)

	return graph, findings, nil
}

func processStatement(path string, lineNum int, stmt string, opts model.AuditOptions, declared, typeSet, attrSet map[string]bool, graph *model.SecpolGraph, findings *[]model.Finding) {
	if m := reTypeDecl.FindStringSubmatch(stmt); len(m) >= 2 {
		t := m[1]
		declared[t] = true
		typeSet[t] = true
		return
	}
	if m := reAttrDecl.FindStringSubmatch(stmt); len(m) == 2 {
		a := m[1]
		declared[a] = true
		attrSet[a] = true
		return
	}
	if reAbilityDecl.MatchString(stmt) {
		return
	}

	if m := reAllowAttach.FindStringSubmatch(stmt); len(m) >= 3 {
		src := m[1]
		paths := parseBraceList(m[2])
		chanType := ""
		if len(m) >= 4 {
			chanType = strings.TrimSpace(m[3])
		}
		if !declared[src] {
			*findings = append(*findings, rules.NewFinding(
				"QNX8-POL-004", path, lineNum, stmt,
				fmt.Sprintf("allow_attach references undeclared type '%s'.", src),
			))
		}
		if chanType != "" && !declared[chanType] {
			// Channel types are implicitly declared or should be declared; register for graph visibility
			typeSet[chanType] = true
			declared[chanType] = true
		}
		for _, p := range paths {
			graph.AttachEdges = append(graph.AttachEdges, model.SecpolAttachEdge{
				TypeName:    src,
				PathPattern: p,
				ChannelType: chanType,
				Kind:        "attach",
				Line:        lineNum,
			})
			if isDangerousWildcardPath(p) {
				*findings = append(*findings, rules.NewFinding(
					"QNX8-POL-002", path, lineNum, stmt,
					fmt.Sprintf("Type '%s' can attach to overly broad path '%s', enabling root namespace hijacking.", src, p),
				))
			}
		}
		return
	}

	if m := reAllowLink.FindStringSubmatch(stmt); len(m) >= 3 {
		src := m[1]
		paths := parseBraceList(m[2])
		if !declared[src] {
			*findings = append(*findings, rules.NewFinding(
				"QNX8-POL-004", path, lineNum, stmt,
				fmt.Sprintf("allow_link references undeclared type '%s'.", src),
			))
		}
		for _, p := range paths {
			graph.AttachEdges = append(graph.AttachEdges, model.SecpolAttachEdge{
				TypeName:    src,
				PathPattern: p,
				Kind:        "link",
				Line:        lineNum,
			})
			if isDangerousWildcardPath(p) {
				*findings = append(*findings, rules.NewFinding(
					"QNX8-POL-002", path, lineNum, stmt,
					fmt.Sprintf("Type '%s' can link overly broad path '%s'.", src, p),
				))
			}
		}
		return
	}

	if m := reAllowRule.FindStringSubmatch(stmt); len(m) == 5 {
		src, dst, cls, rawPerms := m[1], m[2], m[3], m[4]
		perms := parseBraceList(rawPerms)

		if !declared[src] {
			*findings = append(*findings, rules.NewFinding(
				"QNX8-POL-004", path, lineNum, stmt,
				fmt.Sprintf("allow rule references undeclared source type '%s'.", src),
			))
		}
		if !declared[dst] {
			*findings = append(*findings, rules.NewFinding(
				"QNX8-POL-004", path, lineNum, stmt,
				fmt.Sprintf("allow rule references undeclared target type '%s'.", dst),
			))
		}

		switch cls {
		case "channel":
			graph.ChannelEdges = append(graph.ChannelEdges, model.SecpolChannelEdge{
				Source:      src,
				Target:      dst,
				Permissions: perms,
				Line:        lineNum,
			})
		case "ability":
			analyzeAbilities(path, lineNum, stmt, src, perms, opts, graph, findings)
		}
	}
}

func analyzeAbilities(path string, lineNum int, stmt, src string, perms []string, opts model.AuditOptions, graph *model.SecpolGraph, findings *[]model.Finding) {
	isInitLike := src == "init_t" || src == "secpolpush_t" || src == "procnto_t"

	for _, rawAbility := range perms {
		name := rawAbility
		subrange := ""
		if idx := strings.Index(rawAbility, ":"); idx >= 0 {
			name = rawAbility[:idx]
			subrange = rawAbility[idx+1:]
		}
		lowerName := strings.ToLower(strings.TrimPrefix(name, "PROCMGR_AID_"))

		// Skip domain modifier keywords
		if lowerName == "nonroot" || lowerName == "root" || lowerName == "inherit" {
			continue
		}

		dangerous := false

		// Deprecated APS ability on QNX 8.0
		if lowerName == "aps_root" && opts.Target == model.TargetQNX80 {
			dangerous = true
			*findings = append(*findings, rules.NewFinding(
				"QNX8-POL-005", path, lineNum, stmt,
				fmt.Sprintf("Type '%s' grants deprecated 'aps_root' ability; APS was removed in QNX OS 8.0.", src),
			))
		}

		// Bare unrestricted channel_connect
		if lowerName == "channel_connect" && subrange == "" {
			dangerous = true
			*findings = append(*findings, rules.NewFinding(
				"QNX8-POL-006", path, lineNum, stmt,
				fmt.Sprintf("Type '%s' grants unscoped 'channel_connect' ability; prefer explicit 'allow %s <target>:channel connect;'.", src, src),
			))
		}

		// Abilities requiring subrange scoping
		if rangeRequiredAbilities[lowerName] {
			if subrange == "" {
				dangerous = true
				ruleID := "QNX8-POL-003"
				if lowerName == "mem_phys" {
					ruleID = "QNX8-POL-001"
				}
				*findings = append(*findings, rules.NewFinding(
					ruleID, path, lineNum, stmt,
					fmt.Sprintf("Type '%s' grants unscoped '%s' ability without address/UID subrange restriction.", src, lowerName),
				))
			} else if (lowerName == "setuid" || lowerName == "spawn_setuid") && containsRootUID(subrange) {
				dangerous = true
				*findings = append(*findings, rules.NewFinding(
					"QNX8-POL-003", path, lineNum, stmt,
					fmt.Sprintf("Type '%s' permits '%s:%s' which includes UID 0 (root escalation).", src, lowerName, subrange),
				))
			}
		}

		// Critical blanket abilities
		if criticalAbilities[lowerName] {
			if !(lowerName == "mac_policy" && isInitLike) {
				dangerous = true
				*findings = append(*findings, rules.NewFinding(
					"QNX8-POL-001", path, lineNum, stmt,
					fmt.Sprintf("Type '%s' is granted high-privilege ability '%s' (PROCMGR_AID_%s).", src, rawAbility, strings.ToUpper(lowerName)),
				))
			}
		}

		graph.AbilityGrants = append(graph.AbilityGrants, model.SecpolAbilityGrant{
			TypeName:  src,
			Ability:   lowerName,
			Subrange:  subrange,
			Line:      lineNum,
			Dangerous: dangerous,
		})
	}
}

func containsRootUID(subrange string) bool {
	for _, part := range strings.Split(subrange, ",") {
		p := strings.TrimSpace(part)
		if p == "0" || strings.HasPrefix(p, "0-") {
			return true
		}
	}
	return false
}

func isDangerousWildcardPath(p string) bool {
	clean := strings.TrimSpace(strings.TrimPrefix(p, "+"))
	return clean == "/" || clean == "/*" || clean == "/..." || clean == "*" || clean == "/dev/*"
}

func parseBraceList(raw string) []string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	return strings.Fields(s)
}

// GenerateHardenedPolicy synthesizes a least-privilege QNX 8.0 secpol file from discovered buildfile services.
func GenerateHardenedPolicy(services []model.BuildService) string {
	var b strings.Builder
	b.WriteString("# Auto-generated hardened QNX OS 8.0 Security Policy (qnx-guard)\n")
	b.WriteString("# Compile on host:  secpolcompile -o secpol.bin secpol_hardened.secpol\n")
	b.WriteString("# Activate on boot: secpolpush  (before launching services in [+script])\n\n")
	b.WriteString("type init_t;\n")
	b.WriteString("allow init_t self:ability { mac_policy };\n\n")

	seenTypes := map[string]bool{"init_t": true}
	for _, svc := range services {
		tName := svc.SecpolType
		if tName == "" {
			sanitized := regexp.MustCompile(`[^a-zA-Z0-9_]+`).ReplaceAllString(svc.Binary, "_")
			tName = strings.ToLower(sanitized) + "_t"
		}
		if seenTypes[tName] {
			continue
		}
		seenTypes[tName] = true
		b.WriteString(fmt.Sprintf("# Service: %s (recommended launch: on -T %s -u 100:100 %s)\n", svc.Binary, tName, svc.Binary))
		b.WriteString(fmt.Sprintf("type %s;\n", tName))
		switch {
		case strings.Contains(svc.Binary, "slogger2"):
			b.WriteString(fmt.Sprintf("allow_attach %s /dev/slog2;\n", tName))
			b.WriteString(fmt.Sprintf("allow %s self:ability { nonroot pathspace };\n\n", tName))
		case strings.Contains(svc.Binary, "io-sock"):
			b.WriteString(fmt.Sprintf("allow_attach %s /dev/socket;\n", tName))
			b.WriteString(fmt.Sprintf("allow %s self:ability { nonroot pathspace };\n\n", tName))
		default:
			b.WriteString(fmt.Sprintf("allow_attach %s /dev/%s;\n", tName, strings.TrimSuffix(tName, "_t")))
			b.WriteString(fmt.Sprintf("allow %s self:ability { nonroot };\n", tName))
			b.WriteString(fmt.Sprintf("allow %s slogger2_t:channel connect;\n\n", tName))
		}
	}
	return b.String()
}
