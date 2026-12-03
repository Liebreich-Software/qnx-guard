package rules

import "github.com/qnx-guard/qnx-guard/internal/model"

// RuleMeta defines static metadata and regulatory mappings for each qnx-guard rule.
type RuleMeta struct {
	ID          string
	Category    string
	Severity    model.Severity
	Title       string
	Description string
	Remediation string
	Compliance  []model.ComplianceRef
}

var (
	refISO26262FFI   = model.ComplianceRef{Standard: "ISO 26262-6", Clause: "Annex D / 7.4.12", Title: "Freedom from interference & memory/resource partitioning"}
	refISO26262Det   = model.ComplianceRef{Standard: "ISO 26262-6", Clause: "7.4.14", Title: "Deterministic real-time scheduling & bounded resource usage"}
	refISO21434LP    = model.ComplianceRef{Standard: "ISO/SAE 21434", Clause: "10.4.1", Title: "Least privilege & security architecture enforcement"}
	refUNECE155      = model.ComplianceRef{Standard: "UNECE R155", Clause: "Annex 5 Part A (4.3)", Title: "Mitigate unauthorized privilege escalation & exposed debug interfaces"}
	refIEC62443Auth  = model.ComplianceRef{Standard: "IEC 62443-4-2", Clause: "CR 2.1", Title: "Authorization enforcement & mandatory access control"}
	refIEC62443Least = model.ComplianceRef{Standard: "IEC 62443-4-2", Clause: "CR 7.7", Title: "Least functionality & removal of unnecessary services"}
	refIEC62443Int   = model.ComplianceRef{Standard: "IEC 62443-4-2", Clause: "CR 3.4", Title: "Software & binary integrity protections"}
	refEUCRA         = model.ComplianceRef{Standard: "EU CRA", Clause: "Annex I Part I (2)", Title: "Secure by default, minimal attack surface & exploit mitigations"}
	refEUCRALog      = model.ComplianceRef{Standard: "EU CRA", Clause: "Annex I Part I (2)(k)", Title: "Security monitoring & runtime audit logging"}
)

// Catalog contains every deterministic rule supported by qnx-guard.
var Catalog = map[string]RuleMeta{
	// --- Buildfile & Kernel Rules ---
	"QNX8-BLD-001": {
		ID:          "QNX8-BLD-001",
		Category:    "buildfile",
		Severity:    model.SeverityCritical,
		Title:       "ASLR explicitly disabled in procnto (-m~r)",
		Description: "procnto is invoked with -m~r as the effective final -m option, disabling Address Space Layout Randomization (enabled by default in QNX OS 8.0).",
		Remediation: "Remove '~r' from the final procnto -m argument (or explicitly use '-mr') to keep ASLR active.",
		Compliance:  []model.ComplianceRef{refISO21434LP, refIEC62443Int, refEUCRA},
	},
	"QNX8-BLD-002": {
		ID:          "QNX8-BLD-002",
		Category:    "buildfile",
		Severity:    model.SeverityCritical,
		Title:       "Remote debugging daemon (qconn) enabled in production image",
		Description: "qconn provides unauthenticated remote process launch, memory inspection, and filesystem access over TCP (default port 8000).",
		Remediation: "Remove qconn from production IFS buildfiles. Use a separate dev buildfile or conditional debug overlay.",
		Compliance:  []model.ComplianceRef{refUNECE155, refIEC62443Least, refEUCRA},
	},
	"QNX8-BLD-003": {
		ID:          "QNX8-BLD-003",
		Category:    "buildfile",
		Severity:    model.SeverityHigh,
		Title:       "Instrumented kernel (procnto-*-instr) shipped in production profile",
		Description: "An instrumented kernel exposes kernel trace instrumentation hooks and adds runtime latency/attack surface unsuitable for locked-down production images.",
		Remediation: "Switch .bootstrap to the non-instrumented kernel (e.g., procnto-smp) for production releases.",
		Compliance:  []model.ComplianceRef{refISO26262Det, refIEC62443Least},
	},
	"QNX8-BLD-004": {
		ID:          "QNX8-BLD-004",
		Category:    "buildfile",
		Severity:    model.SeverityHigh,
		Title:       "World-writable file or binary in IFS buildfile",
		Description: "An IFS entry specifies world-writable permissions (o+w / 0xx2 / 0xx6 / 0xx7), enabling tampering or local privilege escalation.",
		Remediation: "Restrict IFS permissions to read/execute only (e.g., perms=0555 for binaries, perms=0444 for configs).",
		Compliance:  []model.ComplianceRef{refISO21434LP, refIEC62443Int, refEUCRA},
	},
	"QNX8-BLD-005": {
		ID:          "QNX8-BLD-005",
		Category:    "buildfile",
		Severity:    model.SeverityHigh,
		Title:       "SUID/SGID bit granted on IFS binary",
		Description: "Setuid/setgid binaries inside /proc/boot bypass least-privilege separation; QNX 8.0 recommends secpol types and fine-grained abilities instead.",
		Remediation: "Remove setuid/setgid bits (04xxx/02xxx, +s) and launch the service with 'on -T <type> -u <uid>:<gid>'.",
		Compliance:  []model.ComplianceRef{refISO21434LP, refIEC62443Auth},
	},
	"QNX8-BLD-006": {
		ID:          "QNX8-BLD-006",
		Category:    "buildfile",
		Severity:    model.SeverityHigh,
		Title:       "Persistent service launched without secpol type (missing 'on -T')",
		Description: "A daemon is started in [+script] without 'on -T <secpol_type>', leaving it in the unrestricted default/init type.",
		Remediation: "Wrap the daemon launch with 'on -T <service_type> -u <uid>:<gid> <binary> ...' after 'secpolpush'.",
		Compliance:  []model.ComplianceRef{refISO26262FFI, refISO21434LP, refIEC62443Auth},
	},
	"QNX8-BLD-007": {
		ID:          "QNX8-BLD-007",
		Category:    "buildfile",
		Severity:    model.SeverityMedium,
		Title:       "Persistent service launched as root (missing non-root UID via 'on -u' or '-U')",
		Description: "Running services as UID 0 widens blast radius if compromised; QNX 8.0 services should drop to dedicated non-root UIDs/GIDs.",
		Remediation: "Assign a dedicated non-root UID/GID using 'on -u <uid>:<gid>' or the service's native '-U <uid>:<gid>' flag.",
		Compliance:  []model.ComplianceRef{refISO21434LP, refUNECE155, refEUCRA},
	},
	"QNX8-BLD-008": {
		ID:          "QNX8-BLD-008",
		Category:    "buildfile",
		Severity:    model.SeverityLow,
		Title:       "Shared-memory guard pages not enabled on procnto (-mg)",
		Description: "procnto does not enable '-mg' (guard pages before shared memory allocations, off by default). Guard pages detect linear buffer overflows across shm regions.",
		Remediation: "Add 'g' to procnto's effective -m option (e.g., 'procnto-smp -mrg') for safety-critical builds.",
		Compliance:  []model.ComplianceRef{refISO26262FFI},
	},
	"QNX8-BLD-009": {
		ID:          "QNX8-BLD-009",
		Category:    "buildfile",
		Severity:    model.SeverityMedium,
		Title:       "Invalid mkifs attribute syntax (spaces around '=' or chained '[...]' blocks)",
		Description: "QNX mkifs strictly forbids spaces around '=' inside attributes and multiple '[...]' attribute blocks on a single line.",
		Remediation: "Combine attributes into one bracket block with no spaces around '=', e.g. '[uid=100 gid=100 perms=0555]'.",
		Compliance:  []model.ComplianceRef{refIEC62443Int},
	},
	"QNX8-BLD-010": {
		ID:          "QNX8-BLD-010",
		Category:    "buildfile",
		Severity:    model.SeverityMedium,
		Title:       "No system logger (slogger2) started in [+script]",
		Description: "Without slogger2 running early in boot, kernel, secpol, and service security telemetry cannot be captured via slog2info.",
		Remediation: "Launch 'on -T slogger2_t -u 20:20 slogger2' immediately after 'secpolpush' in [+script].",
		Compliance:  []model.ComplianceRef{refEUCRALog, refUNECE155},
	},
	"QNX8-BLD-011": {
		ID:          "QNX8-BLD-011",
		Category:    "buildfile",
		Severity:    model.SeverityMedium,
		Title:       "Multiple -m options passed to procnto (only the last takes effect)",
		Description: "Per QNX 8.0 procnto semantics, when multiple -m options are specified, all earlier -m flags are silently ignored.",
		Remediation: "Consolidate all memory flags into a single '-m' argument (e.g., '-mrg').",
		Compliance:  []model.ComplianceRef{refISO26262FFI},
	},

	// --- QNX 7.1 -> 8.0 Migration Rules ---
	"QNX8-MIG-001": {
		ID:          "QNX8-MIG-001",
		Category:    "migration",
		Severity:    model.SeverityCritical,
		Title:       "Discontinued Adaptive Partitioning Scheduler (APS) referenced for QNX 8.0 target",
		Description: "APS ([module=aps], sched_aps, on -X aps=, PROCMGR_AID_APS_ROOT) was discontinued and removed in QNX OS 8.0 to support the constant-time low-latency scheduler.",
		Remediation: "Remove APS directives for QNX 8.0. Migrate CPU isolation to sporadic scheduling (SCHED_SPORADIC), per-thread runtime clocks, and explicit CPU affinity (on -R/-C).",
		Compliance:  []model.ComplianceRef{refISO26262Det},
	},
	"QNX8-MIG-002": {
		ID:          "QNX8-MIG-002",
		Category:    "migration",
		Severity:    model.SeverityCritical,
		Title:       "Deprecated legacy io-pkt network stack referenced on QNX 8.0 target",
		Description: "QNX SDP 8.0 drops legacy io-pkt (io-pkt-v4-hc / io-pkt-v6-hc) in favor of the FreeBSD 13.2-derived io-sock networking stack.",
		Remediation: "Migrate network startup to 'on -T io_sock_t io-sock' and move driver/stack tunables to io-sock sysctl options.",
		Compliance:  []model.ComplianceRef{refEUCRA, refIEC62443Int},
	},
	"QNX8-MIG-003": {
		ID:          "QNX8-MIG-003",
		Category:    "migration",
		Severity:    model.SeverityMedium,
		Title:       "Legacy slogger v1 referenced instead of slogger2",
		Description: "Modern QNX 8.0 images rely on slogger2 / slog2info structured cyclic buffers rather than legacy slogger.",
		Remediation: "Replace legacy 'slogger' with 'slogger2' under a dedicated secpol type and non-root UID.",
		Compliance:  []model.ComplianceRef{refEUCRALog},
	},
	"QNX7-APS-001": {
		ID:          "QNX7-APS-001",
		Category:    "buildfile",
		Severity:    model.SeverityHigh,
		Title:       "Legacy QNX 7.1 APS partition budgets exceed 100% CPU",
		Description: "Sum of configured sched_aps CPU percentage budgets exceeds 100%, which fails kernel partition creation at boot.",
		Remediation: "Ensure total sched_aps partition budgets sum to <= 100% (leaving reserve capacity for System partition).",
		Compliance:  []model.ComplianceRef{refISO26262Det},
	},

	// --- QNX Secpol Rules ---
	"QNX8-POL-001": {
		ID:          "QNX8-POL-001",
		Category:    "secpol",
		Severity:    model.SeverityCritical,
		Title:       "Unrestricted high-risk process manager ability granted (PROCMGR_AID_*)",
		Description: "A secpol type is granted a root-equivalent ability (able_priv, xprocess_able, mac_policy, mem_phys without range, io, interrupt, reboot, prot_exec) without scoping.",
		Remediation: "Remove unnecessary privileged abilities or constrain them with explicit address/UID subranges (e.g., 'mem_phys:0x1200000-0x1210000', 'setuid:100-110').",
		Compliance:  []model.ComplianceRef{refISO26262FFI, refISO21434LP, refIEC62443Auth, refUNECE155},
	},
	"QNX8-POL-002": {
		ID:          "QNX8-POL-002",
		Category:    "secpol",
		Severity:    model.SeverityCritical,
		Title:       "Overly broad path-space attach/link wildcard ('/' or '/*')",
		Description: "allow_attach or allow_link grants control over root '/' or top-level wildcard '/*', enabling pathname hijacking across the entire QNX resource manager namespace.",
		Remediation: "Scope allow_attach/allow_link strictly to dedicated subpaths (e.g., '/dev/can0', '/dev/sensor/lidar').",
		Compliance:  []model.ComplianceRef{refISO26262FFI, refIEC62443Auth, refEUCRA},
	},
	"QNX8-POL-003": {
		ID:          "QNX8-POL-003",
		Category:    "secpol",
		Severity:    model.SeverityHigh,
		Title:       "Unscoped setuid/spawn_setuid/chroot ability without subrange",
		Description: "Granting setuid, spawn_setuid, setgid, or chroot without a numeric UID/GID or path subrange allows arbitrary escalation to UID 0.",
		Remediation: "Restrict with an explicit non-zero subrange (e.g., 'setuid:1000-1050' or 'spawn_setuid:200,201').",
		Compliance:  []model.ComplianceRef{refISO21434LP, refUNECE155},
	},
	"QNX8-POL-004": {
		ID:          "QNX8-POL-004",
		Category:    "secpol",
		Severity:    model.SeverityHigh,
		Title:       "Rule references undeclared secpol type",
		Description: "An allow, allow_attach, or allow_link statement uses a type that was never declared via 'type <name>;' or 'attribute <name>;', which fails secpolcompile.",
		Remediation: "Declare the missing type with 'type <name>;' before referencing it in policy rules.",
		Compliance:  []model.ComplianceRef{refIEC62443Auth},
	},
	"QNX8-POL-005": {
		ID:          "QNX8-POL-005",
		Category:    "secpol",
		Severity:    model.SeverityMedium,
		Title:       "Deprecated aps_root ability present in QNX 8.0 security policy",
		Description: "PROCMGR_AID_APS_ROOT (aps_root) controls legacy Adaptive Partitioning, which has been removed in QNX OS 8.0.",
		Remediation: "Remove 'aps_root' from QNX 8.0 security policies.",
		Compliance:  []model.ComplianceRef{refIEC62443Least},
	},
	"QNX8-POL-006": {
		ID:          "QNX8-POL-006",
		Category:    "secpol",
		Severity:    model.SeverityMedium,
		Title:       "Overly broad channel_connect wildcard or self-transition abuse",
		Description: "Granting unrestricted 'channel_connect' without target type qualifier weakens QNX microkernel IPC isolation.",
		Remediation: "Replace bare 'channel_connect' with explicit typed channel rules: 'allow <client_t> <server_t>:channel connect;'.",
		Compliance:  []model.ComplianceRef{refISO26262FFI, refIEC62443Auth},
	},

	// --- Cross-Artifact Correlation Rules ---
	"QNX8-COR-001": {
		ID:          "QNX8-COR-001",
		Category:    "correlation",
		Severity:    model.SeverityCritical,
		Title:       "secpolpush missing from IFS boot script despite security policy present",
		Description: "A .secpol file exists in the project, but [+script] never invokes 'secpolpush' to activate mandatory access control in procnto.",
		Remediation: "Package '/proc/boot/secpol.bin' in the buildfile and invoke 'secpolpush' as the very first security step in [+script].",
		Compliance:  []model.ComplianceRef{refISO21434LP, refIEC62443Auth, refEUCRA},
	},
	"QNX8-COR-002": {
		ID:          "QNX8-COR-002",
		Category:    "correlation",
		Severity:    model.SeverityCritical,
		Title:       "Service launched BEFORE secpolpush in [+script]",
		Description: "One or more daemons start prior to 'secpolpush', bypassing mandatory access control initialization or failing type transition.",
		Remediation: "Move 'secpolpush' above all service launches in [+script].",
		Compliance:  []model.ComplianceRef{refISO26262FFI, refIEC62443Auth},
	},
	"QNX8-COR-003": {
		ID:          "QNX8-COR-003",
		Category:    "correlation",
		Severity:    model.SeverityHigh,
		Title:       "Buildfile 'on -T <type>' references a type not declared in .secpol",
		Description: "Boot script starts a service with a secpol type that does not exist in the project's policy files; the service will fail to spawn under enforcement.",
		Remediation: "Declare the type in your .secpol file with minimal abilities/channels and recompile with secpolcompile.",
		Compliance:  []model.ComplianceRef{refIEC62443Auth},
	},
	"QNX8-COR-004": {
		ID:          "QNX8-COR-004",
		Category:    "correlation",
		Severity:    model.SeverityHigh,
		Title:       "secpolpush invoked in [+script] but /proc/boot/secpol.bin not packaged in IFS",
		Description: "secpolpush defaults to loading /proc/boot/secpol.bin, yet no secpol.bin entry was found in the buildfile IFS payload.",
		Remediation: "Add '[uid=0 gid=0 perms=0444] /proc/boot/secpol.bin=secpol.bin' to your .build file.",
		Compliance:  []model.ComplianceRef{refIEC62443Int, refIEC62443Auth},
	},
	"QNX8-COR-005": {
		ID:          "QNX8-COR-005",
		Category:    "correlation",
		Severity:    model.SeverityLow,
		Title:       "Unused secpol type declared in policy but never referenced in buildfile",
		Description: "Dead policy types accumulate privilege debt over releases and complicate safety audits.",
		Remediation: "Verify whether the type is spawned dynamically via secpol_posix_spawnattr_settypeid(); otherwise prune unused types.",
		Compliance:  []model.ComplianceRef{refIEC62443Least},
	},

	// --- ELF Binary Hardening (qchecksec-compatible) ---
	"QNX8-ELF-001": {
		ID:          "QNX8-ELF-001",
		Category:    "elf",
		Severity:    model.SeverityCritical,
		Title:       "Binary has executable stack (NX disabled / QNT_STACK executable)",
		Description: "Either PT_GNU_STACK has PF_X set or the QNX ELF note QNT_STACK marks the stack executable, allowing direct shellcode execution on the stack.",
		Remediation: "Link with '-Wl,-z,noexecstack' and ensure QNT_STACK executable flag is 'no' (verify via 'elfnote -t QNT_STACK -p <bin>').",
		Compliance:  []model.ComplianceRef{refIEC62443Int, refEUCRA},
	},
	"QNX8-ELF-002": {
		ID:          "QNX8-ELF-002",
		Category:    "elf",
		Severity:    model.SeverityHigh,
		Title:       "Binary not compiled as Position-Independent Executable (No PIE)",
		Description: "Fixed-address ET_EXEC binaries cannot benefit from QNX 8.0 ASLR (procnto -mr). qcc enables PIE by default unless '-nopie' was passed.",
		Remediation: "Rebuild with 'qcc' defaults (remove '-nopie') or pass '-fPIE -pie'.",
		Compliance:  []model.ComplianceRef{refIEC62443Int, refEUCRA},
	},
	"QNX8-ELF-003": {
		ID:          "QNX8-ELF-003",
		Category:    "elf",
		Severity:    model.SeverityHigh,
		Title:       "Missing Full RELRO (GOT/PLT overwrite exposure)",
		Description: "Binary lacks PT_GNU_RELRO and/or immediate binding (BIND_NOW). QNX 8.0 qcc enables Full RELRO by default.",
		Remediation: "Link with '-Wl,-z,relro -Wl,-z,now' via qcc/q++.",
		Compliance:  []model.ComplianceRef{refIEC62443Int, refEUCRA},
	},
	"QNX8-ELF-004": {
		ID:          "QNX8-ELF-004",
		Category:    "elf",
		Severity:    model.SeverityHigh,
		Title:       "Missing Stack Canary protection (__stack_chk_fail absent)",
		Description: "Binary has no stack smashing protector symbols. Invoking ntoaarch64-gcc/ntox86_64-gcc directly instead of qcc skips QNX's default '-fstack-protector-strong'.",
		Remediation: "Compile through 'qcc' / 'q++' or explicitly pass '-fstack-protector-strong'.",
		Compliance:  []model.ComplianceRef{refISO26262FFI, refIEC62443Int, refEUCRA},
	},
	"QNX8-ELF-005": {
		ID:          "QNX8-ELF-005",
		Category:    "elf",
		Severity:    model.SeverityHigh,
		Title:       "Insecure RPATH/RUNPATH allows shared library hijacking",
		Description: "DT_RPATH or DT_RUNPATH contains a relative path ('.', '$ORIGIN/..') or world-writable directory ('/tmp', '/var/tmp').",
		Remediation: "Remove insecure RPATH/RUNPATH entries and rely on trusted '/proc/boot' / '/lib' search paths.",
		Compliance:  []model.ComplianceRef{refIEC62443Int, refUNECE155},
	},
	"QNX8-ELF-006": {
		ID:          "QNX8-ELF-006",
		Category:    "elf",
		Severity:    model.SeverityMedium,
		Title:       "Sanitizer (libubsan) or unstripped DWARF debug info present in production binary",
		Description: "Shipping UBSan runtime or unstripped debug sections increases binary size, exposes internal symbols, and adds unpredictable abort paths in production.",
		Remediation: "Disable '-fsanitize=undefined' and strip symbols (keep separate .sym files offline) for production releases.",
		Compliance:  []model.ComplianceRef{refIEC62443Least, refISO26262Det},
	},
	"QNX8-ELF-007": {
		ID:          "QNX8-ELF-007",
		Category:    "elf",
		Severity:    model.SeverityLow,
		Title:       "AArch64 binary missing Pointer Authentication (PAC) / BTI hardening",
		Description: "QNX 8.0 recommends '-mbranch-protection=pac-ret+leaf' (with procnto -U) on AArch64 targets to defend against ROP/JOP chains.",
		Remediation: "Compile AArch64 binaries with '-mbranch-protection=pac-ret+leaf' and enable 'procnto -U' on PAC-capable silicon.",
		Compliance:  []model.ComplianceRef{refEUCRA},
	},

	// --- Slog2 / QEMU / Tracelogger Runtime Rules ---
	"QNX8-LOG-001": {
		ID:          "QNX8-LOG-001",
		Category:    "slog2",
		Severity:    model.SeverityHigh,
		Title:       "Security policy denial / EPERM detected in slog2 runtime telemetry",
		Description: "slog2info / boot logs recorded a secpol violation, denied ability, or failed secpolpush event.",
		Remediation: "Inspect the denied type and ability in slog2info, grant the minimal scoped permission if legitimate, or block the offending caller.",
		Compliance:  []model.ComplianceRef{refEUCRALog, refIEC62443Auth},
	},
	"QNX8-LOG-002": {
		ID:          "QNX8-LOG-002",
		Category:    "slog2",
		Severity:    model.SeverityCritical,
		Title:       "Kernel/process memory fault (SIGSEGV/SIGABRT/stack overflow) in slog2 log",
		Description: "procnto or a system service logged a fatal memory protection fault or stack canary trip during runtime/QEMU boot.",
		Remediation: "Capture the core/trace with dumper/tracelogger and resolve the memory safety fault before release.",
		Compliance:  []model.ComplianceRef{refISO26262FFI, refEUCRALog},
	},
	"QNX8-LOG-003": {
		ID:          "QNX8-LOG-003",
		Category:    "slog2",
		Severity:    model.SeverityHigh,
		Title:       "Runtime security misconfiguration observed in QEMU / target boot log",
		Description: "Boot telemetry shows qconn started, ASLR disabled, or legacy io-pkt/APS failure at runtime.",
		Remediation: "Fix the underlying IFS buildfile and re-verify on QEMU QNX 8.0 target.",
		Compliance:  []model.ComplianceRef{refUNECE155, refIEC62443Least},
	},
	"QNX8-LOG-004": {
		ID:          "QNX8-LOG-004",
		Category:    "slog2",
		Severity:    model.SeverityMedium,
		Title:       "Real-time scheduling anomaly detected in tracelogger / traceprinter output",
		Description: "Trace telemetry indicates priority inversion, thread starvation, or dropped trace buffers impacting real-time determinism.",
		Remediation: "Review thread priorities, use priority inheritance mutexes, and bound CPU utilization with sporadic scheduling or affinity.",
		Compliance:  []model.ComplianceRef{refISO26262Det},
	},

	// --- C/C++ QNX Source Code Rules ---
	"QNX8-SRC-001": {
		ID:          "QNX8-SRC-001",
		Category:    "source",
		Severity:    model.SeverityHigh,
		Title:       "Direct ThreadCtl(_NTO_TCTL_IO) or unrestricted PROCMGR_AID_IO in source",
		Description: "Requesting full hardware I/O privileges (_NTO_TCTL_IO) grants direct register/port access and breaks strict isolation when unnecessary.",
		Remediation: "Use narrow _NTO_TCTL_IO_PRIV / memory-mapped ranges governed by secpol 'mem_phys:<start>-<end>' instead of blanket I/O privileges.",
		Compliance:  []model.ComplianceRef{refISO26262FFI, refISO21434LP},
	},
	"QNX8-SRC-002": {
		ID:          "QNX8-SRC-002",
		Category:    "source",
		Severity:    model.SeverityHigh,
		Title:       "procmgr_ability() grants dangerous root ability or omits PROCMGR_AOP_LOCK",
		Description: "Calling procmgr_ability() programmatically with PROCMGR_AID_ABLE_PRIV/MEM_PHYS/MAC_POLICY or without locking abilities weakens least-privilege enforcement; QNX 8.0 recommends central secpol management.",
		Remediation: "Move ability definitions into secpol (.secpol), drop root privileges early, and always lock remaining abilities with PROCMGR_AOP_LOCK.",
		Compliance:  []model.ComplianceRef{refISO21434LP, refIEC62443Auth},
	},
	"QNX8-SRC-003": {
		ID:          "QNX8-SRC-003",
		Category:    "source",
		Severity:    model.SeverityHigh,
		Title:       "Unsafe memory-copy C API (strcpy/gets/sprintf) in QNX service source",
		Description: "Unbounded string/buffer functions introduce stack/heap overflow risk in safety-critical C/C++ resource managers.",
		Remediation: "Replace with bounds-checked strlcpy/snprintf/memcpy with explicit size validation and enable _FORTIFY_SOURCE=2.",
		Compliance:  []model.ComplianceRef{refISO26262FFI, refEUCRA},
	},
	"QNX8-SRC-004": {
		ID:          "QNX8-SRC-004",
		Category:    "source",
		Severity:    model.SeverityHigh,
		Title:       "Deprecated QNX 7.1 SchedCtl(SCHED_APS_*) call in C/C++ source",
		Description: "Adaptive Partitioning Scheduler (APS) APIs were removed in QNX OS 8.0 and will fail compilation or runtime migration.",
		Remediation: "Migrate to POSIX SCHED_SPORADIC, per-thread runtime clocks, or CPU runmask affinity.",
		Compliance:  []model.ComplianceRef{refISO26262Det},
	},
	"QNX8-SRC-005": {
		ID:          "QNX8-SRC-005",
		Category:    "source",
		Severity:    model.SeverityCritical,
		Title:       "Resource manager attaches directly to root path '/' or maps executable device memory",
		Description: "Calling resmgr_attach(..., \"/\", ...) hijacks the global pathname space; mmap_device_memory(..., PROT_EXEC, ...) violates W^X memory protection.",
		Remediation: "Attach resource managers only under a dedicated '/dev/<service>' path and map device memory with PROT_READ|PROT_WRITE|PROT_NOCACHE (never PROT_EXEC).",
		Compliance:  []model.ComplianceRef{refISO26262FFI, refIEC62443Int, refEUCRA},
	},
}

// NewFinding builds a model.Finding populated from the central rule catalog.
func NewFinding(ruleID, file string, line int, evidence, detail string) model.Finding {
	meta, ok := Catalog[ruleID]
	if !ok {
		return model.Finding{
			RuleID:      ruleID,
			Category:    "general",
			Severity:    model.SeverityMedium,
			Title:       ruleID,
			Description: detail,
			File:        file,
			Line:        line,
			Evidence:    evidence,
		}
	}
	desc := meta.Description
	if detail != "" {
		desc = detail
	}
	return model.Finding{
		RuleID:      meta.ID,
		Category:    meta.Category,
		Severity:    meta.Severity,
		Title:       meta.Title,
		Description: desc,
		File:        file,
		Line:        line,
		Evidence:    evidence,
		Remediation: meta.Remediation,
		Compliance:  meta.Compliance,
	}
}
