package correlator

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/qnx-guard/qnx-guard/internal/buildfile"
	"github.com/qnx-guard/qnx-guard/internal/elfcheck"
	"github.com/qnx-guard/qnx-guard/internal/model"
	"github.com/qnx-guard/qnx-guard/internal/rules"
	"github.com/qnx-guard/qnx-guard/internal/secpol"
	"github.com/qnx-guard/qnx-guard/internal/slog"
	"github.com/qnx-guard/qnx-guard/internal/source"
)

const ToolVersion = "1.0.0"

var trackedStandards = []string{
	"ISO 26262-6",
	"ISO/SAE 21434",
	"UNECE R155",
	"IEC 62443-4-2",
	"EU CRA",
}

// RunAudit recursively inspects a QNX project directory (or single artifact) and correlates all findings.
func RunAudit(targetPath string, opts model.AuditOptions) (model.AuditReport, error) {
	if opts.Target == "" {
		opts.Target = model.TargetQNX80
	}
	if opts.Profile == "" {
		opts.Profile = model.ProfileProd
	}

	report := model.AuditReport{
		ToolVersion: ToolVersion,
		GeneratedAt: time.Now().UTC(),
		TargetPath:  targetPath,
		TargetOS:    opts.Target,
		Profile:     opts.Profile,
		Summary: map[model.Severity]int{
			model.SeverityCritical: 0,
			model.SeverityHigh:     0,
			model.SeverityMedium:   0,
			model.SeverityLow:      0,
			model.SeverityInfo:     0,
		},
	}

	info, err := os.Stat(targetPath)
	if err != nil {
		return report, err
	}

	var files []string
	if !info.IsDir() {
		files = []string{targetPath}
	} else {
		err = filepath.WalkDir(targetPath, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" || name == ".idea" {
					return filepath.SkipDir
				}
				return nil
			}
			files = append(files, p)
			return nil
		})
		if err != nil {
			return report, err
		}
	}
	sort.Strings(files)

	typeSet := map[string]bool{}
	attrSet := map[string]bool{}

	for _, f := range files {
		rel := f
		if info.IsDir() {
			if r, err := filepath.Rel(targetPath, f); err == nil {
				rel = r
			}
		}
		kind := classifyFile(f)
		switch kind {
		case "buildfile":
			report.ArtifactsCount++
			sum, ff, err := buildfile.AnalyzeFile(f, opts)
			if err != nil {
				return report, err
			}
			sum.File = rel
			for i := range sum.Services {
				sum.Services[i].File = rel
			}
			normalizeFindingPaths(ff, rel)
			report.Buildfiles = append(report.Buildfiles, sum)
			report.Findings = append(report.Findings, ff...)

		case "secpol":
			report.ArtifactsCount++
			g, ff, err := secpol.AnalyzeFile(f, opts)
			if err != nil {
				return report, err
			}
			report.Secpol.Files = append(report.Secpol.Files, rel)
			for _, t := range g.Types {
				typeSet[t] = true
			}
			for _, a := range g.Attributes {
				attrSet[a] = true
			}
			report.Secpol.ChannelEdges = append(report.Secpol.ChannelEdges, g.ChannelEdges...)
			report.Secpol.AttachEdges = append(report.Secpol.AttachEdges, g.AttachEdges...)
			report.Secpol.AbilityGrants = append(report.Secpol.AbilityGrants, g.AbilityGrants...)
			normalizeFindingPaths(ff, rel)
			report.Findings = append(report.Findings, ff...)

		case "elf":
			report.ArtifactsCount++
			rep, ff, err := elfcheck.AnalyzeFile(f, opts)
			if err != nil {
				continue // skip unreadable/truncated binaries gracefully
			}
			rep.File = rel
			normalizeFindingPaths(ff, rel)
			report.ELFBinaries = append(report.ELFBinaries, rep)
			report.Findings = append(report.Findings, ff...)

		case "slog":
			report.ArtifactsCount++
			sum, ff, err := slog.AnalyzeFile(f, opts)
			if err != nil {
				return report, err
			}
			report.Slog.Files = append(report.Slog.Files, rel)
			report.Slog.TotalLines += sum.TotalLines
			report.Slog.SecpolDenials += sum.SecpolDenials
			report.Slog.ProcntoFaults += sum.ProcntoFaults
			report.Slog.MigrationErrors += sum.MigrationErrors
			report.Slog.RuntimeWarnings += sum.RuntimeWarnings
			report.Slog.TraceAnomalies += sum.TraceAnomalies
			normalizeFindingPaths(ff, rel)
			report.Findings = append(report.Findings, ff...)

		case "source":
			report.ArtifactsCount++
			ff, err := source.AnalyzeFile(f, opts)
			if err != nil {
				return report, err
			}
			normalizeFindingPaths(ff, rel)
			report.Findings = append(report.Findings, ff...)
		}
	}

	for t := range typeSet {
		report.Secpol.Types = append(report.Secpol.Types, t)
	}
	sort.Strings(report.Secpol.Types)
	for a := range attrSet {
		report.Secpol.Attributes = append(report.Secpol.Attributes, a)
	}
	sort.Strings(report.Secpol.Attributes)

	// Cross-Artifact Correlation Engine (.build <-> .secpol)
	correlate(&report, typeSet, attrSet)

	// Sort findings deterministically by severity desc, rule_id asc, file asc, line asc
	sort.Slice(report.Findings, func(i, j int) bool {
		ri := model.SeverityRank(report.Findings[i].Severity)
		rj := model.SeverityRank(report.Findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if report.Findings[i].RuleID != report.Findings[j].RuleID {
			return report.Findings[i].RuleID < report.Findings[j].RuleID
		}
		if report.Findings[i].File != report.Findings[j].File {
			return report.Findings[i].File < report.Findings[j].File
		}
		return report.Findings[i].Line < report.Findings[j].Line
	})

	// Compute summary counts, overall score, grade, and regulatory standard readiness
	computeScores(&report)
	return report, nil
}

func classifyFile(path string) string {
	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(path))

	switch ext {
	case ".build", ".bld":
		return "buildfile"
	case ".secpol", ".pol":
		return "secpol"
	case ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp":
		return "source"
	case ".log", ".slog2", ".trace":
		return "slog"
	}

	if strings.Contains(base, "secpol") && ext == ".txt" {
		return "secpol"
	}
	if (strings.Contains(base, "slog2") || strings.Contains(base, "tracelogger") || strings.Contains(base, "traceprinter") || strings.Contains(base, "qemu_boot")) && ext == ".txt" {
		return "slog"
	}
	if ext == "" || ext == ".elf" || ext == ".so" || ext == ".bin" {
		if elfcheck.IsELF(path) {
			return "elf"
		}
	}
	return "ignore"
}

func normalizeFindingPaths(ff []model.Finding, rel string) {
	for i := range ff {
		ff[i].File = rel
	}
}

func correlate(report *model.AuditReport, typeSet, attrSet map[string]bool) {
	hasSecpol := len(report.Secpol.Files) > 0
	referencedTypes := map[string]bool{}

	for _, b := range report.Buildfiles {
		if hasSecpol && !b.HasSecpolPush {
			report.Findings = append(report.Findings, rules.NewFinding(
				"QNX8-COR-001", b.File, 1, "secpolpush missing from [+script]",
				fmt.Sprintf("Project defines security policy (%s), but '%s' never invokes 'secpolpush' to enforce it.", strings.Join(report.Secpol.Files, ", "), b.File),
			))
		}
		if b.HasSecpolPush && !b.HasSecpolBin {
			report.Findings = append(report.Findings, rules.NewFinding(
				"QNX8-COR-004", b.File, b.SecpolPushLine, "secpolpush without /proc/boot/secpol.bin",
				fmt.Sprintf("'%s' invokes 'secpolpush' at line %d, but no 'secpol.bin' payload is packaged in the IFS.", b.File, b.SecpolPushLine),
			))
		}

		for _, svc := range b.Services {
			if b.HasSecpolPush && svc.BeforePush {
				report.Findings = append(report.Findings, rules.NewFinding(
					"QNX8-COR-002", b.File, svc.Line, svc.Command,
					fmt.Sprintf("Service '%s' starts at line %d BEFORE 'secpolpush' at line %d.", svc.Binary, svc.Line, b.SecpolPushLine),
				))
			}
			if svc.SecpolType != "" {
				referencedTypes[svc.SecpolType] = true
				if hasSecpol && !typeSet[svc.SecpolType] && !attrSet[svc.SecpolType] {
					report.Findings = append(report.Findings, rules.NewFinding(
						"QNX8-COR-003", b.File, svc.Line, svc.Command,
						fmt.Sprintf("Buildfile launches '%s' with 'on -T %s', but '%s' is not declared in any .secpol file.", svc.Binary, svc.SecpolType, svc.SecpolType),
					))
				}
			}
		}
	}

	// Detect orphaned secpol types not referenced by buildfiles or channel/attach rules
	if len(report.Buildfiles) > 0 && hasSecpol {
		usedInGraph := map[string]bool{}
		for _, e := range report.Secpol.ChannelEdges {
			usedInGraph[e.Source] = true
			usedInGraph[e.Target] = true
		}
		for _, a := range report.Secpol.AttachEdges {
			usedInGraph[a.TypeName] = true
			if a.ChannelType != "" {
				usedInGraph[a.ChannelType] = true
			}
		}
		for _, t := range report.Secpol.Types {
			if t == "init_t" || t == "procnto_t" || t == "secpolpush_t" || strings.HasSuffix(t, "_chan_t") || strings.HasSuffix(t, "_client_t") {
				continue
			}
			if !referencedTypes[t] && !usedInGraph[t] {
				report.Findings = append(report.Findings, rules.NewFinding(
					"QNX8-COR-005", report.Secpol.Files[0], 0, fmt.Sprintf("type %s;", t),
					fmt.Sprintf("Secpol type '%s' is declared but never launched via 'on -T' in any buildfile or connected in the IPC graph.", t),
				))
			}
		}
	}
}

func computeScores(report *model.AuditReport) {
	penalty := 0
	for _, f := range report.Findings {
		report.Summary[f.Severity]++
		switch f.Severity {
		case model.SeverityCritical:
			penalty += 15
		case model.SeverityHigh:
			penalty += 7
		case model.SeverityMedium:
			penalty += 3
		case model.SeverityLow:
			penalty += 1
		}
	}
	score := 100 - penalty
	if score < 0 {
		score = 0
	}
	report.Score = score

	switch {
	case score >= 95 && report.Summary[model.SeverityCritical] == 0:
		report.Grade = "A+"
	case score >= 85 && report.Summary[model.SeverityCritical] == 0:
		report.Grade = "A"
	case score >= 70:
		report.Grade = "B"
	case score >= 50:
		report.Grade = "C"
	case score >= 30:
		report.Grade = "D"
	default:
		report.Grade = "F"
	}

	// Build per-standard compliance matrix
	for _, std := range trackedStandards {
		sc := model.StandardScore{Standard: std}
		stdPenalty := 0
		for _, f := range report.Findings {
			matched := false
			for _, ref := range f.Compliance {
				if ref.Standard == std {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			sc.TotalHits++
			switch f.Severity {
			case model.SeverityCritical:
				sc.Critical++
				stdPenalty += 25
			case model.SeverityHigh:
				sc.High++
				stdPenalty += 12
			case model.SeverityMedium:
				sc.Medium++
				stdPenalty += 5
			case model.SeverityLow:
				sc.Low++
				stdPenalty += 2
			}
		}
		readiness := 100 - stdPenalty
		if readiness < 0 {
			readiness = 0
		}
		sc.Readiness = readiness
		sc.Passed = (sc.Critical == 0 && sc.High == 0)
		report.Standards = append(report.Standards, sc)
	}
}
