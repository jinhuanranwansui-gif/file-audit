#!/usr/bin/env python3
"""file_audit.py - Multi-format file structure auditor (v1).

Detects a file's format by magic bytes and runs format-specific checks:
  - PE:     sections / entropy / imports / suspicious APIs
  - Mach-O: header / load commands / segments / sections
  - ELF:    header / program headers / section headers
  - ZIP:    EOCD / entry count / central directory sanity
  - ONNX:   protobuf top-level fields / external_data references

Usage: python file_audit.py <file> [file2 ...]
"""
import struct
import math
import sys
import os
import datetime

SUSPICIOUS = {
    "CreateProcessW", "CreateProcessA", "CreateRemoteThread", "OpenProcess",
    "VirtualAllocEx", "WriteProcessMemory", "NtCreateThreadEx",
    "VirtualAlloc", "VirtualProtect", "SetWindowsHookExW", "SetWindowsHookExA",
    "GetAsyncKeyState", "WSAStartup", "InternetOpenW", "URLDownloadToFileW",
    "WinHttpOpen", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "CryptEncrypt", "CryptDecrypt", "LoadLibraryW", "LoadLibraryA",
    "GetProcAddress", "CreateThread", "RegSetValueExW", "CreateServiceW",
}


def entropy(data):
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    h = 0.0
    for c in freq:
        if c:
            p = c / n
            h -= p * math.log2(p)
    return h


def rva_to_off(rva, sections):
    for s in sections:
        if s["va"] <= rva < s["va"] + max(s["vsize"], s["rawsize"]):
            return s["rawptr"] + (rva - s["va"])
    return None


def cstr(data, off):
    end = data.find(b"\0", off)
    if end < 0:
        end = len(data)
    return data[off:end].decode("latin-1", "replace")


# ---------------------------------------------------------------------------
# format detection
# ---------------------------------------------------------------------------

def detect_format(data, path=""):
    if data[:2] == b"MZ":
        return "pe"
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return "macho-le"
    if data[:4] in (b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        return "macho-be"
    if data[:4] == b"\xca\xfe\xba\xbe":
        return "macho-fat"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if data[:5] == b"%PDF-":
        return "pdf"
    if path.lower().endswith(".onnx"):
        return "onnx"
    # ONNX has no fixed magic; extension is the reliable signal
    return "unknown"


# ---------------------------------------------------------------------------
# PE
# ---------------------------------------------------------------------------

def audit_pe(data, path):
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        print("  [PE] bad PE signature")
        return
    coff = pe_off + 4
    machine, nsec, timestamp, _, _, optsize, _ = struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    is64 = magic == 0x20B
    entry = struct.unpack_from("<I", data, opt + 16)[0]
    imagebase = struct.unpack_from("<Q", data, opt + 24)[0] if is64 else struct.unpack_from("<I", data, opt + 28)[0]
    subsystem = struct.unpack_from("<H", data, opt + 68)[0]
    print(f"  [PE] machine=0x{machine:04x} {'PE32+' if is64 else 'PE32'} "
          f"entry=0x{entry:x} base=0x{imagebase:x} subsys={subsystem} sections={nsec}")
    sec_off = opt + optsize
    sections = []
    for _ in range(nsec):
        name = data[sec_off:sec_off + 8].rstrip(b"\0").decode("latin-1", "replace")
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, sec_off + 8)
        ch = struct.unpack_from("<I", data, sec_off + 36)[0]
        h = entropy(data[rawptr:rawptr + rawsize])
        perm = ""
        if ch & 0x20000000: perm += "X"
        if ch & 0x40000000: perm += "R"
        if ch & 0x80000000: perm += "W"
        sections.append(dict(name=name, va=va, vsize=vsize, rawptr=rawptr, rawsize=rawsize, ch=ch, entropy=h))
        print(f"    {name:8} H={h:.2f} {perm}")
        sec_off += 40
    # imports
    if is64:
        imp_rva = struct.unpack_from("<I", data, opt + 120)[0]
    else:
        imp_rva = struct.unpack_from("<I", data, opt + 104)[0]
    hits = {}
    off = rva_to_off(imp_rva, sections) if imp_rva else None
    if off:
        i = 0
        while True:
            desc = data[off + i * 20:off + i * 20 + 20]
            if len(desc) < 20:
                break
            ilt, _, _, name_rva, iat = struct.unpack("<IIIII", desc)
            if name_rva == 0:
                break
            n_off = rva_to_off(name_rva, sections)
            dll = cstr(data, n_off) if n_off else "?"
            thunk = ilt or iat
            t_off = rva_to_off(thunk, sections) if thunk else None
            if t_off:
                t = 0
                while True:
                    if is64:
                        val = struct.unpack_from("<Q", data, t_off + t * 8)[0]
                        if val == 0:
                            break
                        if not (val & 0x8000000000000000):
                            f_off = rva_to_off(val & 0x7FFFFFFF, sections)
                            if f_off:
                                fn = cstr(data, f_off + 2)
                                if fn in SUSPICIOUS:
                                    hits.setdefault(fn, dll)
                    else:
                        val = struct.unpack_from("<I", data, t_off + t * 4)[0]
                        if val == 0:
                            break
                        if not (val & 0x80000000):
                            f_off = rva_to_off(val, sections)
                            if f_off:
                                fn = cstr(data, f_off + 2)
                                if fn in SUSPICIOUS:
                                    hits.setdefault(fn, dll)
                    t += 1
            i += 1
    if hits:
        print("  [PE] suspicious APIs:")
        for fn, dll in hits.items():
            print(f"    {fn:32} <- {dll}")


# ---------------------------------------------------------------------------
# Mach-O
# ---------------------------------------------------------------------------

MACHO_CPU = {0x01000007: "x86_64", 0x0100000C: "arm64", 0x00000007: "i386", 0x0000000C: "arm"}


def audit_macho(data, path):
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic in (0xFEEDFACF, 0xFEEDFACE):
        endian = "<"
        is64 = magic == 0xFEEDFACF
    elif magic in (0xCFFAEDFE, 0xCEFAEDFE):
        endian = ">"
        is64 = magic == 0xCFFAEDFE
    else:
        print(f"  [Mach-O] unsupported magic 0x{magic:08x}")
        return
    header_size = 32 if is64 else 28
    cputype, cpusub, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(endian + "IIIIII", data, 4)
    print(f"  [Mach-O] {'64' if is64 else '32'}-bit {MACHO_CPU.get(cputype, hex(cputype))} "
          f"filetype={filetype} ncmds={ncmds} sizeofcmds={sizeofcmds} flags=0x{flags:x}")
    # walk load commands
    off = header_size
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            break
        if cmd == 0x19 and is64:  # LC_SEGMENT_64
            segname = data[off + 8:off + 24].rstrip(b"\0").decode("latin-1", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(endian + "QQQQ", data, off + 24)
            maxprot, initprot, nsects = struct.unpack_from(endian + "III", data, off + 56)[:3]
            print(f"    seg {segname:16} vmaddr=0x{vmaddr:x} vmsize=0x{vmsize:x} "
                  f"fileoff=0x{fileoff:x} filesize=0x{filesize:x} prot=0x{initprot:x} nsects={nsects}")
            sec_off = off + 72
            for _s in range(nsects):
                if sec_off + 80 > off + cmdsize:
                    break
                sectname = data[sec_off:sec_off + 16].rstrip(b"\0").decode("latin-1", "replace")
                segn2 = data[sec_off + 16:sec_off + 32].rstrip(b"\0").decode("latin-1", "replace")
                addr, size = struct.unpack_from(endian + "QQ", data, sec_off + 32)
                offset = struct.unpack_from(endian + "I", data, sec_off + 48)[0]
                h = entropy(data[offset:offset + size]) if offset and size else 0.0
                print(f"      sect {sectname:16} addr=0x{addr:x} size=0x{size:x} H={h:.2f}")
                sec_off += 80
        elif cmd == 0x19 and not is64:  # LC_SEGMENT (32-bit)
            segname = data[off + 8:off + 24].rstrip(b"\0").decode("latin-1", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(endian + "IIII", data, off + 24)
            print(f"    seg {segname:16} vmaddr=0x{vmaddr:x} vmsize=0x{vmsize:x} "
                  f"fileoff=0x{fileoff:x} filesize=0x{filesize:x}")
        elif cmd == 0x1 and is64:  # LC_SEGMENT_64? (actually 0x19)
            pass
        off += cmdsize


# ---------------------------------------------------------------------------
# ELF
# ---------------------------------------------------------------------------

ELF_MACHINE = {3: "x86", 62: "x86_64", 40: "ARM", 183: "AArch64", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64"}
ELF_TYPE = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}


def audit_elf(data, path):
    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else ">"
    is64 = ei_class == 2
    if is64:
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)
    else:
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHIIIIIHHHHHH", data, 16)
    print(f"  [ELF] {'64' if is64 else '32'}-bit {ELF_MACHINE.get(e_machine, hex(e_machine))} "
          f"type={ELF_TYPE.get(e_type, e_type)} entry=0x{e_entry:x} phnum={e_phnum} shnum={e_shnum}")
    # section table with names
    names = b""
    if e_shoff and e_shnum:
        if is64:
            sh = struct.unpack_from(endian + "IIQQQQIIQQ", data, e_shoff + e_shstrndx * e_shentsize)
            names_off = sh[4]
            names_size = sh[5]
        else:
            sh = struct.unpack_from(endian + "IIIIIIIIII", data, e_shoff + e_shstrndx * e_shentsize)
            names_off = sh[4]
            names_size = sh[5]
        names = data[names_off:names_off + names_size]
        for i in range(e_shnum):
            if is64:
                sh = struct.unpack_from(endian + "IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
            else:
                sh = struct.unpack_from(endian + "IIIIIIIIII", data, e_shoff + i * e_shentsize)
            name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size = sh[:6]
            name = cstr(names, name_off) if name_off < len(names) else ""
            h = entropy(data[sh_offset:sh_offset + sh_size]) if sh_type != 8 and sh_size else 0.0
            print(f"    {name:20} type={sh_type} size=0x{sh_size:x} H={h:.2f}")


# ---------------------------------------------------------------------------
# ZIP / ONNX / PDF
# ---------------------------------------------------------------------------

def audit_zip(data, path):
    eocd = data.rfind(b"PK\x05\x06")
    if eocd < 0:
        print("  [ZIP] no EOCD record (truncated or streaming)")
        return
    disk, cd_disk, cd_entries_disk, cd_entries, cd_size, cd_off, comment_len = struct.unpack_from("<HHHHIIH", data, eocd + 4)
    print(f"  [ZIP] entries={cd_entries} cd_size=0x{cd_size:x} cd_off=0x{cd_off:x} comment={comment_len}")
    if cd_off + cd_size > len(data):
        print("  [ZIP] WARNING: central directory beyond EOF (truncated)")


def audit_onnx(data, path):
    # ONNX is a protobuf; check for external_data references and op names
    text = data[: min(len(data), 4 * 1024 * 1024)].decode("latin-1", "replace")
    flags = []
    for kw in ("external_data", "location", "onnx", "Gemm", "MatMul", "Conv"):
        if kw in text:
            flags.append(kw)
    print(f"  [ONNX] protobuf-like, keywords: {', '.join(flags) if flags else '(none found)'}")
    if "external_data" in text:
        print("  [ONNX] WARNING: external_data references present — model reads external files")


def audit_pdf(data, path):
    text = data[:4096].decode("latin-1", "replace")
    print(f"  [PDF] header: {text.splitlines()[0] if text.splitlines() else '?'}")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def audit(path):
    data = open(path, "rb").read()
    print(f"file:   {path}")
    print(f"size:   {len(data):,} bytes")
    fmt = detect_format(data, path)
    print(f"format: {fmt}")
    if fmt == "pe":
        audit_pe(data, path)
    elif fmt.startswith("macho"):
        audit_macho(data, path)
    elif fmt == "elf":
        audit_elf(data, path)
    elif fmt == "zip":
        audit_zip(data, path)
    elif fmt == "pdf":
        audit_pdf(data, path)
    elif fmt == "onnx":
        audit_onnx(data, path)
    else:
        print("  [unknown] no handler for this format")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    for p in sys.argv[1:]:
        print("=" * 64)
        try:
            audit(p)
        except Exception as e:
            print(f"error: {e}")
        print()
