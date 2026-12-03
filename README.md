# file-audit

Zero-dependency multi-format file structure auditor.

One command answers: **what is this file, is its structure sane, and does it look suspicious?**

No `pip install`, no external tools — pure Python `struct`.

## Supported formats

| Format | Checks |
|---|---|
| **PE** (Windows exe/dll) | sections, entropy, W+X sections, imports, suspicious APIs |
| **Mach-O** (macOS) | header, load commands, segments, sections, entropy |
| **ELF** (Linux) | header, section table, section entropy |
| **ZIP** | EOCD, entry count, central directory sanity |
| **ONNX** (AI models) | protobuf keywords, `external_data` references |
| **PDF** | header |

## Usage

```sh
python file_audit.py <file> [file2 ...]
```

## Example

```sh
$ python file_audit.py ./Godot_console.exe
file:   ./Godot_console.exe
size:   198,152 bytes
format: pe
  [PE] machine=0x8664 PE32+ entry=0x1400 base=0x140000000 subsys=3 sections=10
    .text    H=6.22 XR
    .data    H=1.10 RW
    ...
  [PE] suspicious APIs:
    CreateProcessW                   <- KERNEL32.dll
    VirtualProtect                   <- KERNEL32.dll
```

```sh
$ python file_audit.py ./rg-macos
format: macho-le
[Mach-O] 64-bit x86_64 filetype=2 ncmds=18 sizeofcmds=1968 flags=0xa00085
  seg __PAGEZERO   vmaddr=0x0          vmsize=0x100000000
  seg __TEXT       vmaddr=0x100000000  prot=0x5 (RX) nsects=7
    __text H=6.25  __stubs  __gcc_except_tab  __const H=6.33
  ...
```

## What it is (and isn't)

It is a **triage tool**: 30 lines of output to decide whether a file is worth deeper analysis.

It is **not** a full parser, disassembler, or sandbox. For deep analysis use `radare2`, `Ghidra`, `pefile`, `lief`, or `craft-anything`.

## Design principles

1. **Magic-byte dispatch** — detect format, then run a format-specific audit.
2. **Only the suspicious traits** — section entropy (>7.0), W+X, entry outside `.text`, suspicious imported APIs, `external_data` refs.
3. **Zero dependencies** — works on a fresh machine with only Python.

## Tested against

- PE: Godot console launcher (MinGW, 198 KB)
- ELF: busybox 1.35.0 x86_64 musl (1.13 MB)
- Mach-O: ripgrep 14.1.1 x86_64-apple-darwin (5 MB)
- ZIP: a repaired 111-entry ZIP
- ONNX: mnist-12.onnx (26 KB)
- PDF: minimal PDF

## License

MIT
