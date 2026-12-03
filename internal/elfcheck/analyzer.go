package elfcheck

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"strings"

	"github.com/qnx-guard/qnx-guard/internal/model"
	"github.com/qnx-guard/qnx-guard/internal/rules"
)

const (
	// QNX ELF note constants verified against QNX 8.0 `elfnote -t QNT_STACK`:
	// name = "QNX", type = 3 (QNT_STACK), desc = [stacksize:u32, stackalloc:u32, noexec:u32]
	// where noexec == 1 means executable: no (NX enabled), 0 means executable: yes!
	qnxNoteName = "QNX"
	qntStack    = 3

	// ELF dynamic flags
	dfBindNow   = 0x00000008
	df1Now      = 0x00000001
	df1Pie      = 0x08000000
	dtFlags     = elf.DT_FLAGS
	dtFlags1    = elf.DT_FLAGS_1
	ptGnuRelro  = elf.ProgType(0x6474e552)
	ptGnuStack  = elf.ProgType(0x6474e551)

	// GNU property note constants for AArch64 PAC/BTI
	ntGnuPropertyType0       = 5
	gnuPropAArch64Feature1   = 0xc0000000
	gnuPropAArch64FeatureBTI = 1 << 0
	gnuPropAArch64FeaturePAC = 1 << 1
)

// IsELF checks the 4-byte ELF magic header without fully parsing the file.
func IsELF(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [4]byte
	if _, err := f.Read(magic[:]); err != nil {
		return false
	}
	return magic == [4]byte{0x7f, 'E', 'L', 'F'}
}

// AnalyzeFile performs qchecksec-compatible pure-Go ELF binary security inspection (including QNX QNT_STACK notes).
func AnalyzeFile(path string, opts model.AuditOptions) (model.ELFSecurityReport, []model.Finding, error) {
	ef, err := elf.Open(path)
	if err != nil {
		return model.ELFSecurityReport{}, nil, err
	}
	defer ef.Close()

	rep := model.ELFSecurityReport{
		File:    path,
		Machine: ef.Machine.String(),
		ELFType: ef.Type.String(),
		RELRO:   "None",
		NX:      true, // Default safe unless PT_GNU_STACK has PF_X or QNT_STACK says executable
	}
	var findings []model.Finding

	// 1. Inspect Program Headers (PT_GNU_STACK, PT_GNU_RELRO, PT_INTERP, PT_NOTE)
	hasGnuRelro := false
	hasInterp := false
	for _, p := range ef.Progs {
		switch p.Type {
		case ptGnuRelro:
			hasGnuRelro = true
		case ptGnuStack:
			if p.Flags&elf.PF_X != 0 {
				rep.NX = false
			}
		case elf.PT_INTERP:
			hasInterp = true
		case elf.PT_NOTE:
			data, err := readProgBytes(p)
			if err == nil {
				parseNotes(data, ef.ByteOrder, &rep)
			}
		}
	}

	// Also inspect SHT_NOTE sections (in case PT_NOTE was omitted in a relocatable/custom QNX fixture)
	for _, sec := range ef.Sections {
		if sec.Type == elf.SHT_NOTE {
			if data, err := sec.Data(); err == nil {
				parseNotes(data, ef.ByteOrder, &rep)
			}
		}
		if sec.Name == ".debug_info" || sec.Name == ".debug_line" {
			rep.HasDebugInfo = true
		}
	}

	// 2. Inspect Dynamic section (BIND_NOW, PIE, RPATH, RUNPATH, DT_NEEDED)
	bindNow := false
	hasDF1Pie := false
	if dynLibs, err := ef.ImportedLibraries(); err == nil {
		rep.NeededLibs = dynLibs
		for _, lib := range dynLibs {
			lower := strings.ToLower(lib)
			if strings.Contains(lower, "ubsan") {
				rep.HasUBSan = true
			}
			if strings.Contains(lower, "libc.so.6") || strings.Contains(lower, "libsocket") || strings.Contains(lower, "libsecpol") {
				if strings.Contains(lower, "libsecpol") || strings.Contains(lower, "libqnx") {
					rep.IsQNXBinary = true
				}
			}
		}
	}
	if vals, err := ef.DynString(elf.DT_RPATH); err == nil && len(vals) > 0 {
		rep.RPath = strings.Join(vals, ":")
	}
	if vals, err := ef.DynString(elf.DT_RUNPATH); err == nil && len(vals) > 0 {
		rep.RunPath = strings.Join(vals, ":")
	}

	if dynVals, err := ef.DynValue(elf.DT_BIND_NOW); err == nil && len(dynVals) > 0 {
		bindNow = true
	}
	if flags, err := ef.DynValue(dtFlags); err == nil {
		for _, v := range flags {
			if v&dfBindNow != 0 {
				bindNow = true
			}
		}
	}
	if flags1, err := ef.DynValue(dtFlags1); err == nil {
		for _, v := range flags1 {
			if v&df1Now != 0 {
				bindNow = true
			}
			if v&df1Pie != 0 {
				hasDF1Pie = true
			}
		}
	}

	// Determine RELRO level
	if hasGnuRelro && bindNow {
		rep.RELRO = "Full"
	} else if hasGnuRelro {
		rep.RELRO = "Partial"
	} else {
		rep.RELRO = "None"
	}

	// Determine PIE (only meaningful for executables; shared libraries without PT_INTERP/DF_1_PIE are PIC by nature)
	isExecutable := ef.Type == elf.ET_EXEC || (ef.Type == elf.ET_DYN && (hasInterp || hasDF1Pie))
	if ef.Type == elf.ET_DYN && (hasInterp || hasDF1Pie) {
		rep.PIE = true
	} else if ef.Type == elf.ET_DYN {
		// Shared object (.so)
		rep.PIE = true
	}

	// 3. Inspect dynamic & static symbols for Stack Canaries & Fortify
	checkSymbols(ef, &rep)

	// 4. Emit deterministic findings
	if !rep.NX || (rep.QNTStackPresent && !rep.QNTStackNoExec) {
		evidence := "PT_GNU_STACK has PF_X (executable stack)"
		if rep.QNTStackPresent && !rep.QNTStackNoExec {
			evidence = "QNX ELF note QNT_STACK (type=3) sets executable=yes (noexec flag=0)"
		}
		findings = append(findings, rules.NewFinding(
			"QNX8-ELF-001", path, 0, evidence,
			"Binary permits executable stack pages, violating W^X protection.",
		))
	}

	if isExecutable && !rep.PIE {
		findings = append(findings, rules.NewFinding(
			"QNX8-ELF-002", path, 0, fmt.Sprintf("e_type=%s (no PIE)", ef.Type),
			"Executable is linked as fixed-address ET_EXEC (No PIE) and cannot benefit from QNX 8.0 ASLR.",
		))
	}

	if rep.RELRO != "Full" {
		findings = append(findings, rules.NewFinding(
			"QNX8-ELF-003", path, 0, fmt.Sprintf("RELRO=%s", rep.RELRO),
			fmt.Sprintf("Binary has %s RELRO instead of Full RELRO (-Wl,-z,relro -Wl,-z,now).", rep.RELRO),
		))
	}

	if !rep.StackCanary {
		findings = append(findings, rules.NewFinding(
			"QNX8-ELF-004", path, 0, "__stack_chk_fail / __stack_chk_guard absent",
			"No stack canary symbols detected; binary may have been built with '-fno-stack-protector' or by invoking raw gcc instead of QNX 'qcc'.",
		))
	}

	for _, rp := range []struct {
		kind, val string
	}{{"DT_RPATH", rep.RPath}, {"DT_RUNPATH", rep.RunPath}} {
		if rp.val != "" && isInsecureRPath(rp.val) {
			findings = append(findings, rules.NewFinding(
				"QNX8-ELF-005", path, 0, fmt.Sprintf("%s=%s", rp.kind, rp.val),
				fmt.Sprintf("Binary embeds insecure %s='%s' containing relative or writable path.", rp.kind, rp.val),
			))
		}
	}

	if opts.Profile == model.ProfileProd && (rep.HasUBSan || rep.HasDebugInfo) {
		reason := "unstripped DWARF .debug_info section"
		if rep.HasUBSan {
			reason = "linked against libubsan sanitizer runtime"
		}
		findings = append(findings, rules.NewFinding(
			"QNX8-ELF-006", path, 0, reason,
			fmt.Sprintf("Production binary contains %s.", reason),
		))
	}

	if ef.Machine == elf.EM_AARCH64 && opts.Profile == model.ProfileProd && !rep.AArch64PAC {
		findings = append(findings, rules.NewFinding(
			"QNX8-ELF-007", path, 0, "AArch64 GNU_PROPERTY_AARCH64_FEATURE_1_PAC absent",
			"AArch64 binary lacks Pointer Authentication (PAC) branch protection (-mbranch-protection=pac-ret+leaf).",
		))
	}

	return rep, findings, nil
}

func readProgBytes(p *elf.Prog) ([]byte, error) {
	if p.Filesz == 0 || p.Filesz > 1024*1024 {
		return nil, fmt.Errorf("skip note segment of size %d", p.Filesz)
	}
	buf := make([]byte, p.Filesz)
	_, err := p.ReadAt(buf, 0)
	return buf, err
}

func align4(n uint32) uint32 {
	return (n + 3) &^ 3
}

func parseNotes(data []byte, order binary.ByteOrder, rep *model.ELFSecurityReport) {
	offset := uint32(0)
	total := uint32(len(data))
	for offset+12 <= total {
		namesz := order.Uint32(data[offset : offset+4])
		descsz := order.Uint32(data[offset+4 : offset+8])
		ntype := order.Uint32(data[offset+8 : offset+12])
		offset += 12

		nameAligned := align4(namesz)
		descAligned := align4(descsz)
		if offset+nameAligned+descAligned > total {
			break
		}

		name := string(bytes.TrimRight(data[offset:offset+namesz], "\x00"))
		desc := data[offset+nameAligned : offset+nameAligned+descsz]
		offset += nameAligned + descAligned

		if name == qnxNoteName {
			rep.IsQNXBinary = true
			if ntype == qntStack && len(desc) >= 12 {
				rep.QNTStackPresent = true
				noexecFlag := order.Uint32(desc[8:12])
				// Verified from QNX 8.0 elfnote: 1 = non-executable (executable: no), 0 = executable: yes
				rep.QNTStackNoExec = (noexecFlag != 0)
				if !rep.QNTStackNoExec {
					rep.NX = false
				}
			}
		}

		if name == "GNU" && ntype == ntGnuPropertyType0 {
			parseGNUProperties(desc, order, rep)
		}
	}
}

func parseGNUProperties(desc []byte, order binary.ByteOrder, rep *model.ELFSecurityReport) {
	// Each property in 64-bit ELF is 8-byte aligned: pr_type(u32), pr_datasz(u32), data...
	off := 0
	for off+8 <= len(desc) {
		prType := order.Uint32(desc[off : off+4])
		prSize := int(order.Uint32(desc[off+4 : off+8]))
		off += 8
		if off+prSize > len(desc) {
			break
		}
		if prType == gnuPropAArch64Feature1 && prSize >= 4 {
			feat := order.Uint32(desc[off : off+4])
			if feat&gnuPropAArch64FeaturePAC != 0 {
				rep.AArch64PAC = true
			}
			if feat&gnuPropAArch64FeatureBTI != 0 {
				rep.AArch64BTI = true
			}
		}
		aligned := (prSize + 7) &^ 7
		off += aligned
	}
}

func checkSymbols(ef *elf.File, rep *model.ELFSecurityReport) {
	inspect := func(syms []elf.Symbol) {
		for _, s := range syms {
			if s.Name == "__stack_chk_fail" || s.Name == "__stack_chk_guard" || s.Name == "__stack_chk_fail_local" {
				rep.StackCanary = true
			}
			if strings.HasPrefix(s.Name, "__") && strings.HasSuffix(s.Name, "_chk") {
				rep.Fortify = true
			}
		}
	}
	if syms, err := ef.DynamicSymbols(); err == nil {
		inspect(syms)
	}
	if syms, err := ef.Symbols(); err == nil {
		inspect(syms)
	}
}

func isInsecureRPath(val string) bool {
	for _, entry := range strings.Split(val, ":") {
		e := strings.TrimSpace(entry)
		if e == "" || e == "." || strings.HasPrefix(e, "./") || strings.Contains(e, "..") {
			return true
		}
		if strings.HasPrefix(e, "/tmp") || strings.HasPrefix(e, "/var/tmp") || strings.HasPrefix(e, "/dev/shm") {
			return true
		}
		if !strings.HasPrefix(e, "/") && !strings.HasPrefix(e, "$ORIGIN") {
			return true
		}
	}
	return false
}
