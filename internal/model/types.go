package model

import "time"

// Severity represents finding severity levels aligned with SARIF & automotive CSMS triage.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// SeverityRank returns an integer rank (higher = more severe) for sorting & gating.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// TargetOS identifies the QNX target version being audited.
type TargetOS string

const (
	TargetQNX80 TargetOS = "qnx80"
	TargetQNX71 TargetOS = "qnx71"
)

// Profile identifies deployment hardening strictness.
type Profile string

const (
	ProfileProd Profile = "prod"
	ProfileDev  Profile = "dev"
)

// ComplianceRef maps a rule to an automotive / industrial / EU cybersecurity clause.
type ComplianceRef struct {
	Standard string `json:"standard"`
	Clause   string `json:"clause"`
	Title    string `json:"title"`
}

// Finding represents a single deterministic security, safety, or migration issue.
type Finding struct {
	RuleID      string          `json:"rule_id"`
	Category    string          `json:"category"` // buildfile, secpol, elf, slog2, source, correlation, migration
	Severity    Severity        `json:"severity"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	File        string          `json:"file"`
	Line        int             `json:"line,omitempty"`
	Evidence    string          `json:"evidence,omitempty"`
	Remediation string          `json:"remediation"`
	Compliance  []ComplianceRef `json:"compliance,omitempty"`
}

// BuildService represents a daemon/service launched inside a .build [+script] block.
type BuildService struct {
	Command     string `json:"command"`
	Binary      string `json:"binary"`
	SecpolType  string `json:"secpol_type,omitempty"`
	RunUID      string `json:"run_uid,omitempty"`
	UsesOnT     bool   `json:"uses_on_t"`
	UsesOnU     bool   `json:"uses_on_u"`
	Line        int    `json:"line"`
	BeforePush  bool   `json:"before_secpolpush"`
	File        string `json:"file"`
}

// BuildfileSummary captures parsed QNX mkifs buildfile metadata for cross-artifact correlation.
type BuildfileSummary struct {
	File             string         `json:"file"`
	KernelBinary     string         `json:"kernel_binary,omitempty"`
	ProcntoFlags     string         `json:"procnto_flags,omitempty"`
	ASLREnabled      bool           `json:"aslr_enabled"`
	GuardPages       bool           `json:"guard_pages"`
	PACFlagEnabled   bool           `json:"pac_flag_enabled"`
	HasSecpolBin     bool           `json:"has_secpol_bin"`
	HasSecpolPush    bool           `json:"has_secpolpush"`
	SecpolPushLine   int            `json:"secpolpush_line,omitempty"`
	UsesLegacyAPS    bool           `json:"uses_legacy_aps"`
	APSBudgetTotal   int            `json:"aps_budget_total,omitempty"`
	UsesLegacyIoPkt  bool           `json:"uses_legacy_iopkt"`
	UsesIoSock       bool           `json:"uses_iosock"`
	HasQconn         bool           `json:"has_qconn"`
	Services         []BuildService `json:"services,omitempty"`
}

// SecpolAbilityGrant records an ability granted to a security policy type.
type SecpolAbilityGrant struct {
	TypeName  string `json:"type_name"`
	Ability   string `json:"ability"`
	Subrange  string `json:"subrange,omitempty"`
	Line      int    `json:"line"`
	Dangerous bool   `json:"dangerous"`
}

// SecpolChannelEdge records a channel IPC edge between two secpol types.
type SecpolChannelEdge struct {
	Source      string   `json:"source"`
	Target      string   `json:"target"`
	Permissions []string `json:"permissions"`
	Line        int      `json:"line"`
}

// SecpolAttachEdge records an allow_attach or allow_link path-space binding.
type SecpolAttachEdge struct {
	TypeName    string `json:"type_name"`
	PathPattern string `json:"path_pattern"`
	ChannelType string `json:"channel_type,omitempty"`
	Kind        string `json:"kind"` // attach or link
	Line        int    `json:"line"`
}

// SecpolGraph captures the full QNX Mandatory Access Control security model for visualization & correlation.
type SecpolGraph struct {
	Files         []string             `json:"files,omitempty"`
	Types         []string             `json:"types,omitempty"`
	Attributes    []string             `json:"attributes,omitempty"`
	ChannelEdges  []SecpolChannelEdge  `json:"channel_edges,omitempty"`
	AttachEdges   []SecpolAttachEdge   `json:"attach_edges,omitempty"`
	AbilityGrants []SecpolAbilityGrant `json:"ability_grants,omitempty"`
}

// ELFSecurityReport holds qchecksec-compatible binary hardening inspection results.
type ELFSecurityReport struct {
	File            string   `json:"file"`
	Machine         string   `json:"machine"`
	ELFType         string   `json:"elf_type"`
	IsQNXBinary     bool     `json:"is_qnx_binary"`
	PIE             bool     `json:"pie"`
	RELRO           string   `json:"relro"` // Full, Partial, None
	NX              bool     `json:"nx"`
	QNTStackPresent bool     `json:"qnt_stack_present"`
	QNTStackNoExec  bool     `json:"qnt_stack_noexec"`
	StackCanary     bool     `json:"stack_canary"`
	Fortify         bool     `json:"fortify"`
	RPath           string   `json:"rpath,omitempty"`
	RunPath         string   `json:"runpath,omitempty"`
	AArch64PAC      bool     `json:"aarch64_pac"`
	AArch64BTI      bool     `json:"aarch64_bti"`
	HasDebugInfo    bool     `json:"has_debug_info"`
	HasUBSan        bool     `json:"has_ubsan"`
	NeededLibs      []string `json:"needed_libs,omitempty"`
}

// SlogSummary holds parsed runtime log & trace telemetry counts.
type SlogSummary struct {
	Files             []string `json:"files,omitempty"`
	TotalLines        int      `json:"total_lines"`
	SecpolDenials     int      `json:"secpol_denials"`
	ProcntoFaults     int      `json:"procnto_faults"`
	MigrationErrors   int      `json:"migration_errors"`
	RuntimeWarnings   int      `json:"runtime_warnings"`
	TraceAnomalies    int      `json:"trace_anomalies"`
}

// StandardScore aggregates compliance status for a regulatory standard.
type StandardScore struct {
	Standard   string `json:"standard"`
	Passed     bool   `json:"passed"`
	Critical   int    `json:"critical"`
	High       int    `json:"high"`
	Medium     int    `json:"medium"`
	Low        int    `json:"low"`
	TotalHits  int    `json:"total_hits"`
	Readiness  int    `json:"readiness_pct"`
}

// AuditOptions configures an audit run.
type AuditOptions struct {
	Target  TargetOS
	Profile Profile
}

// AuditReport is the complete, deterministic output of qnx-guard.
type AuditReport struct {
	ToolVersion    string              `json:"tool_version"`
	GeneratedAt    time.Time           `json:"generated_at"`
	TargetPath     string              `json:"target_path"`
	TargetOS       TargetOS            `json:"target_os"`
	Profile        Profile             `json:"profile"`
	Score          int                 `json:"score"`
	Grade          string              `json:"grade"`
	ArtifactsCount int                 `json:"artifacts_count"`
	Summary        map[Severity]int    `json:"summary"`
	Findings       []Finding           `json:"findings"`
	Buildfiles     []BuildfileSummary  `json:"buildfiles,omitempty"`
	Secpol         SecpolGraph         `json:"secpol"`
	ELFBinaries    []ELFSecurityReport `json:"elf_binaries,omitempty"`
	Slog           SlogSummary         `json:"slog"`
	Standards      []StandardScore     `json:"standards"`
}
