#!/usr/bin/env python3
"""Focused, read-only FM transport audit over the extracted Android firmware tree.

Writes only text evidence. No proprietary firmware binaries are copied into artifacts.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
import sys

if len(sys.argv) != 3:
    raise SystemExit("usage: fm_transport_deep_audit.py EXTRACTED_FS_ROOT OUTPUT_TXT")

fs_root = Path(sys.argv[1])
out_path = Path(sys.argv[2])
out_path.parent.mkdir(parents=True, exist_ok=True)
lines: list[str] = [
    "SM-X216B Android 16 — focused FM transport deep audit",
    "Read-only extraction; proprietary binaries remain on the ephemeral runner.",
    f"Filesystem root: {fs_root}",
    "",
]

def add_file(label: str, path: Path) -> None:
    lines.append(f"===== {label}: {path} =====")
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        lines.extend(f"{i:05d}: {line}" for i, line in enumerate(text.splitlines(), 1))
        if not text:
            lines.append("<empty file>")
    except Exception as exc:
        lines.append(f"<READ ERROR: {type(exc).__name__}: {exc}>")
    lines.append("")

if not fs_root.exists():
    lines.append("ERROR: extracted filesystem root does not exist.")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    raise SystemExit(0)

# 1) Full init script and rc service context.
init_paths = sorted(p for p in fs_root.rglob("init.qti.fm.sh") if p.is_file())
rc_paths = sorted(p for p in fs_root.rglob("init.qti.fm.rc") if p.is_file())
for p in init_paths:
    add_file("FULL init.qti.fm.sh", p)
for p in rc_paths:
    add_file("FULL init.qti.fm.rc", p)
if not init_paths:
    lines.append("NOT FOUND: init.qti.fm.sh")
if not rc_paths:
    lines.append("NOT FOUND: init.qti.fm.rc")

# 2) Exact module load order and dependency graph around bt_fm_slim.ko.
module_files = []
for name in ("modules.dep", "modules.load", "modules.alias", "modules.softdep", "modules.blocklist"):
    module_files.extend(sorted(p for p in fs_root.rglob(name) if p.is_file()))
for p in module_files:
    add_file(p.name, p)

dep_files = [p for p in fs_root.rglob("modules.dep") if p.is_file()]
load_files = [p for p in fs_root.rglob("modules.load") if p.is_file()]
for dep_path in dep_files:
    root = dep_path.parent
    rel_target = None
    for candidate in root.rglob("bt_fm_slim.ko"):
        rel_target = candidate.relative_to(root).as_posix()
        break
    lines.append(f"===== BT_FM_SLIM DEPENDENCY ANALYSIS: {dep_path} =====")
    if rel_target is None:
        lines.append("bt_fm_slim.ko not found under this module root.")
        continue
    lines.append(f"TARGET MODULE: {rel_target}")
    # Normalize modules.dep paths to basenames: vendor modules.dep uses
    # /vendor/lib/modules/... while the extracted tree is rooted elsewhere.
    dep_map: dict[str, list[str]] = {}
    for raw in dep_path.read_text(errors="replace").splitlines():
        if ":" not in raw:
            continue
        key, val = raw.split(":", 1)
        dep_map[Path(key.strip()).name] = [Path(x).name for x in val.strip().split()]
    closure: set[str] = set()
    def visit(mod: str) -> None:
        mod = Path(mod).name
        if mod in closure:
            return
        closure.add(mod)
        for child in dep_map.get(mod, []):
            visit(child)
    visit(rel_target)
    for mod in sorted(closure):
        lines.append(f"DEPENDENCY_CLOSURE: {mod}: {' '.join(dep_map.get(mod, []))}")
    for load_path in load_files:
        if load_path.parent != root:
            continue
        order = [x.strip() for x in load_path.read_text(errors="replace").splitlines()
                 if x.strip() and not x.lstrip().startswith("#")]
        matches = [(i + 1, entry) for i, entry in enumerate(order)
                   if "bt_fm_slim.ko" in entry]
        lines.append(f"LOAD_FILE: {load_path}")
        lines.append(f"BT_FM_SLIM_LOAD_ENTRIES: {matches if matches else 'not listed'}")
        lines.append("ORDERED_NEIGHBORS:")
        for pos, entry in enumerate(order):
            if "bt_fm_slim.ko" in entry:
                lo, hi = max(0, pos - 12), min(len(order), pos + 13)
                lines.extend(f"  {i+1}: {order[i]}" for i in range(lo, hi))
    lines.append("")

# 3) ELF symbols and exact function bodies in the FM and QTI Bluetooth HALs.
wanted = (
    "DataHandler::Init", "DataHandler::Open", "DataHandler::SendData",
    "FmHci::initialize", "FmHci::sendDataToController",
    "UartController::Init", "HciUartTransport::OpenUart",
    "HciUartTransport::InitTransport",
)
elfs = sorted(p for p in fs_root.rglob("*.so") if p.is_file())
cxxfilt = shutil.which("c++filt")
objdump = next((shutil.which(x) for x in
                ("aarch64-linux-gnu-objdump", "arm-linux-gnueabi-objdump", "llvm-objdump", "objdump")
                if shutil.which(x)), None)
found: set[str] = set()
for elf in elfs:
    name = elf.name.lower()
    if not any(token in name for token in ("bluetooth", "fm", "hci")):
        continue
    readelf = shutil.which("readelf")
    if not readelf:
        lines.append("readelf unavailable; ELF symbol inspection skipped.")
        break
    proc = subprocess.run([readelf, "-Ws", str(elf)], capture_output=True, text=True, errors="replace")
    if proc.returncode:
        continue
    sym_rows = []
    for row in proc.stdout.splitlines():
        fields = row.split()
        if len(fields) < 8 or "FUNC" not in fields or fields[6] == "UND":
            continue
        mangled = fields[-1]
        demangled = mangled
        if cxxfilt:
            demangled = subprocess.run([cxxfilt, mangled], capture_output=True,
                                       text=True, errors="replace").stdout.strip() or mangled
        if any(token in demangled for token in wanted):
            try:
                addr, size = int(fields[1], 16), int(fields[2], 10)
            except ValueError:
                continue
            sym_rows.append((addr, size, mangled, demangled))
    if not sym_rows:
        continue
    lines.append(f"===== TARGET ELF: {elf} =====")
    for addr, size, mangled, demangled in sorted(set(sym_rows)):
        found.add(demangled)
        lines.append(f"FUNCTION: {demangled}")
        lines.append(f"  ELF_SYMBOL: {mangled}; address=0x{addr:x}; size={size}")
        if objdump and size > 0:
            tool = objdump
            cmd = [tool, "-drwC", f"--start-address=0x{addr:x}",
                   f"--stop-address=0x{addr + size:x}", str(elf)]
            dis = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
            if dis.stdout:
                lines.extend("  " + ln for ln in dis.stdout.splitlines())
            else:
                lines.append(f"  DISASSEMBLY_UNAVAILABLE: {dis.stderr[:800]}")
        lines.append("")
for target in wanted:
    matches = [x for x in found if target in x]
    lines.append(f"SYMBOL_STATUS {target}: {'FOUND: ' + '; '.join(matches) if matches else 'not found in selected FM/BT ELF files'}")

# 3b) Resolve useful runtime strings from the selected ELF files. This is
# especially important for UART device paths and serial configuration clues.
strings_tool = shutil.which("strings")
if strings_tool:
    string_pattern = re.compile(
        r"(/dev/[A-Za-z0-9_./-]+|tty[A-Za-z0-9_.-]+|"
        r"baud|UART|userial|rfkill|HCI|WCN|FM|SMD|iris)",
        re.I,
    )
    for elf in elfs:
        if not any(token in elf.name.lower() for token in ("bluetooth", "fm", "hci")):
            continue
        proc = subprocess.run([strings_tool, "-a", "-n", "4", str(elf)],
                              capture_output=True, text=True, errors="replace")
        hits = sorted({line.strip() for line in proc.stdout.splitlines()
                       if string_pattern.search(line)})
        if hits:
            lines.append(f"===== RELEVANT ELF STRINGS: {elf} =====")
            lines.extend(f"  {item[:300]}" for item in hits[:500])
            lines.append("")

# 4) Explicitly inventory transport-related strings and references in init/config.
lines.append("")
lines.append("===== TRANSPORT / STARTUP REFERENCE SCAN =====")
pattern = re.compile(r"radio_iris_transport|fmsmd_set|bt_fm_slim|fm_dl|fm_qsoc_patches|"
                     r"DataHandler|HciUartTransport|UartController|IFmHci", re.I)
for p in sorted(fs_root.rglob("*")):
    if not p.is_file() or p.stat().st_size > 8_000_000:
        continue
    if p.suffix.lower() not in {".rc", ".sh", ".conf", ".cfg", ".xml", ".prop", ".dep", ".load", ".alias", ".softdep"}:
        continue
    try:
        for i, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
            if pattern.search(line):
                lines.append(f"{p.relative_to(fs_root)}:{i}: {line.strip()[:600]}")
    except Exception:
        pass

lines.extend([
    "",
    "===== INTERPRETATION GUARDRAILS =====",
    "Static symbol/disassembly evidence establishes code paths, not live controller response.",
    "A module dependency or modules.load entry establishes packaging/load intent, not successful runtime insertion.",
    "FM operation without radio_iris_transport requires a usable BT HCI transport and controller support for the FM vendor protocol.",
])
out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {out_path} ({out_path.stat().st_size} bytes)")
