package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/qnx-guard/qnx-guard/internal/correlator"
	"github.com/qnx-guard/qnx-guard/internal/elfcheck"
	"github.com/qnx-guard/qnx-guard/internal/model"
	"github.com/qnx-guard/qnx-guard/internal/report"
	"github.com/qnx-guard/qnx-guard/internal/rules"
	"github.com/qnx-guard/qnx-guard/internal/secpol"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "audit":
		err = runAudit(args)
	case "fix":
		err = runFix(args)
	case "migrate":
		err = runMigrate(args)
	case "checksec":
		err = runChecksec(args)
	case "rules":
		runRules()
	case "version", "-v", "--version":
		fmt.Printf("qnx-guard v%s (QNX OS 8.0 Safety, Security & Migration Host Auditor)\n", correlator.ToolVersion)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand %q\n\n", cmd)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`qnx-guard — QNX OS 8.0 Safety, Security Policy & Migration Host Auditor

Usage:
  qnx-guard audit    [flags] <path>   Full multi-artifact audit (.build, .secpol, ELF, C/C++, slog2)
  qnx-guard fix      [flags] <path>   Generate hardened QNX 8.0 .secpol skeleton from buildfile services
  qnx-guard migrate  [flags] <path>   QNX 7.1 -> QNX 8.0 migration readiness report (APS, io-pkt, secpol)
  qnx-guard checksec <binary-or-dir>  qchecksec-compatible cross-host ELF hardening inspector
  qnx-guard rules                     List all compliance rules and ISO/IEC/UNECE/CRA mappings
  qnx-guard version                   Print tool version

Examples:
  qnx-guard audit ./examples/vulnerable_automotive_ecu --out-dir ./output/vuln
  qnx-guard audit ./examples/hardened_automotive_ecu --fail-on high --format sarif
  qnx-guard migrate ./examples/legacy_qnx71_migration
  qnx-guard checksec ./examples/hardened_automotive_ecu/bin`)
}

func runAudit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	targetOS := fs.String("target", "qnx80", "Target QNX OS version: qnx80 or qnx71")
	profile := fs.String("profile", "prod", "Hardening profile: prod or dev")
	format := fs.String("format", "terminal", "Stdout format: terminal, json, sarif, markdown, html")
	outDir := fs.String("out-dir", "", "Optional directory to write ALL report formats (json, sarif, md, html)")
	failOn := fs.String("fail-on", "none", "Return exit code 2 if finding >= severity: critical, high, medium, low, none")

	if err := fs.Parse(reorderFlags(args)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("audit requires a target file or directory path")
	}
	targetPath := fs.Arg(0)

	opts := model.AuditOptions{
		Target:  model.TargetOS(strings.ToLower(*targetOS)),
		Profile: model.Profile(strings.ToLower(*profile)),
	}
	rep, err := correlator.RunAudit(targetPath, opts)
	if err != nil {
		return err
	}

	if *outDir != "" {
		if err := writeAllReports(*outDir, rep); err != nil {
			return err
		}
	}

	switch strings.ToLower(*format) {
	case "terminal":
		fmt.Print(report.RenderTerminal(rep))
	case "json":
		raw, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
	case "sarif":
		raw, err := report.RenderSARIF(rep)
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
	case "markdown", "md":
		fmt.Print(report.RenderMarkdown(rep))
	case "html":
		html, err := report.RenderHTML(rep)
		if err != nil {
			return err
		}
		fmt.Print(html)
	default:
		return fmt.Errorf("unsupported format %q", *format)
	}

	if shouldFail(rep, *failOn) {
		os.Exit(2)
	}
	return nil
}

func runFix(args []string) error {
	fs := flag.NewFlagSet("fix", flag.ExitOnError)
	outFile := fs.String("out", "", "Write generated hardened .secpol policy to file (default stdout)")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("fix requires a target directory or .build file")
	}

	rep, err := correlator.RunAudit(fs.Arg(0), model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		return err
	}

	var allServices []model.BuildService
	for _, b := range rep.Buildfiles {
		allServices = append(allServices, b.Services...)
	}
	policyText := secpol.GenerateHardenedPolicy(allServices)
	if *outFile != "" {
		if err := os.WriteFile(*outFile, []byte(policyText), 0o644); err != nil {
			return err
		}
		fmt.Printf("Wrote hardened QNX 8.0 secpol policy (%d services) to %s\n", len(allServices), *outFile)
		return nil
	}
	fmt.Print(policyText)
	return nil
}

func runMigrate(args []string) error {
	fs := flag.NewFlagSet("migrate", flag.ExitOnError)
	format := fs.String("format", "terminal", "Output format: terminal or json")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("migrate requires a legacy QNX 7.1 directory or .build file")
	}
	rep, err := correlator.RunAudit(fs.Arg(0), model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
	if err != nil {
		return err
	}

	var migFindings []model.Finding
	for _, f := range rep.Findings {
		if f.Category == "migration" || f.RuleID == "QNX8-POL-005" || f.RuleID == "QNX8-SRC-004" || f.RuleID == "QNX8-BLD-006" {
			migFindings = append(migFindings, f)
		}
	}

	if *format == "json" {
		raw, err := json.MarshalIndent(migFindings, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
		return nil
	}

	fmt.Println("========================================================================")
	fmt.Printf("  QNX 7.1 -> QNX OS 8.0 Migration Readiness Report (%s)\n", fs.Arg(0))
	fmt.Println("========================================================================")
	fmt.Printf("  Migration Blockers & Hardening Upgrades Found: %d\n", len(migFindings))
	fmt.Println("------------------------------------------------------------------------")
	for _, f := range migFindings {
		fmt.Printf("  [%-8s] %-12s %s:%d\n", f.Severity, f.RuleID, f.File, f.Line)
		fmt.Printf("             %s\n", f.Title)
		fmt.Printf("             Action: %s\n", f.Remediation)
	}
	if len(migFindings) == 0 {
		fmt.Println("  READY FOR QNX OS 8.0: No discontinued APS/io-pkt/legacy references found.")
	}
	fmt.Println("========================================================================")
	return nil
}

func runChecksec(args []string) error {
	fs := flag.NewFlagSet("checksec", flag.ExitOnError)
	format := fs.String("format", "terminal", "Output format: terminal or json")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("checksec requires an ELF binary or directory")
	}

	target := fs.Arg(0)
	var reports []model.ELFSecurityReport
	info, err := os.Stat(target)
	if err != nil {
		return err
	}

	if !info.IsDir() {
		r, _, err := elfcheck.AnalyzeFile(target, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd})
		if err != nil {
			return err
		}
		reports = append(reports, r)
	} else {
		_ = filepath.WalkDir(target, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if elfcheck.IsELF(p) {
				if r, _, aerr := elfcheck.AnalyzeFile(p, model.AuditOptions{Target: model.TargetQNX80, Profile: model.ProfileProd}); aerr == nil {
					reports = append(reports, r)
				}
			}
			return nil
		})
	}

	if *format == "json" {
		raw, err := json.MarshalIndent(reports, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
		return nil
	}

	fmt.Printf("%-42s %-11s %-4s %-7s %-4s %-9s %-6s %-7s\n",
		"BINARY", "ARCH", "PIE", "RELRO", "NX", "QNT_STACK", "CANARY", "FORTIFY")
	fmt.Println(strings.Repeat("-", 96))
	for _, r := range reports {
		qnt := "N/A"
		if r.QNTStackPresent {
			if r.QNTStackNoExec {
				qnt = "NX(ok)"
			} else {
				qnt = "EXEC(!)"
			}
		}
		fmt.Printf("%-42s %-11s %-4t %-7s %-4t %-9s %-6t %-7t\n",
			filepath.Base(r.File), strings.TrimPrefix(r.Machine, "EM_"), r.PIE, r.RELRO, r.NX, qnt, r.StackCanary, r.Fortify)
	}
	return nil
}

func runRules() {
	ids := make([]string, 0, len(rules.Catalog))
	for id := range rules.Catalog {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	fmt.Printf("%-14s %-9s %-12s %s\n", "RULE ID", "SEVERITY", "CATEGORY", "TITLE")
	fmt.Println(strings.Repeat("-", 96))
	for _, id := range ids {
		m := rules.Catalog[id]
		fmt.Printf("%-14s %-9s %-12s %s\n", m.ID, m.Severity, m.Category, m.Title)
	}
}

func writeAllReports(dir string, rep model.AuditReport) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	jsonBytes, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "report.json"), jsonBytes, 0o644); err != nil {
		return err
	}
	sarifBytes, err := report.RenderSARIF(rep)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "report.sarif"), sarifBytes, 0o644); err != nil {
		return err
	}
	md := report.RenderMarkdown(rep)
	if err := os.WriteFile(filepath.Join(dir, "report.md"), []byte(md), 0o644); err != nil {
		return err
	}
	html, err := report.RenderHTML(rep)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "dashboard.html"), []byte(html), 0o644); err != nil {
		return err
	}
	return nil
}

func shouldFail(rep model.AuditReport, threshold string) bool {
	t := strings.ToUpper(strings.TrimSpace(threshold))
	if t == "" || t == "NONE" {
		return false
	}
	minRank := model.SeverityRank(model.Severity(t))
	if minRank == 0 {
		return false
	}
	for _, f := range rep.Findings {
		if model.SeverityRank(f.Severity) >= minRank {
			return true
		}
	}
	return false
}

// reorderFlags lets users place positional paths before flags (e.g. `qnx-guard audit ./proj --out-dir ./out`).
func reorderFlags(args []string) []string {
	var flags, pos []string
	valueFlags := map[string]bool{
		"--target": true, "-target": true,
		"--profile": true, "-profile": true,
		"--format": true, "-format": true,
		"--out-dir": true, "-out-dir": true,
		"--fail-on": true, "-fail-on": true,
		"--out": true, "-out": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if valueFlags[a] && !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}
