#!/usr/bin/env python3
"""Read-only inventory of Samsung AP/BL/CP firmware components for RF/CDSP review.

The script extracts only selected image files into the ephemeral Actions runner,
unpacks filesystem images read-only, and emits a text-only report. It never
modifies a device and never publishes proprietary firmware binaries.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

if len(sys.argv) != 4:
    raise SystemExit("usage: android16_firmware_audit.py COMPONENT_DIR REPORT_DIR FUS_VERSION")

component_dir = Path(sys.argv[1])
report_dir = Path(sys.argv[2])
fus_version = sys.argv[3]
work = report_dir / "working"
selected = work / "selected"
lp_dir = work / "logical_partitions"
selected.mkdir(parents=True, exist_ok=True)
report_dir.mkdir(parents=True, exist_ok=True)

report: list[str] = [
    "Samsung SM-X216B Android 16 — RF/CDSP firmware audit",
    "Extended pass: DSP filesystem and modem FAT-container inspection.",
    f"FUS version: {fus_version}",
    "Scope: read-only analysis of AP, BL and CP components; no flashing or device changes.",
    "Binary firmware files are temporary and are not included in the published artifact.",
    "",
]

# Only select partition images, modem/boot-chain binaries, and RF/DSP-related blobs.
name_re = re.compile(
    r"(?:vendor|super|dtbo|boot|init_boot|vendor_boot|vendor_dlkm|odm|odm_dlkm|"
    r"system_dlkm|vbmeta|modem|non-hlos|dsp|cdsp|xbl|abl|tz|hyp|devcfg|"
    r"radio|rf|firmware)",
    re.I,
)
ext_re = re.compile(r"\.(?:img|bin|mbn|elf|mdt)(?:\.lz4)?$", re.I)

tar_paths = sorted(component_dir.glob("*.tar.md5")) + sorted(component_dir.glob("*.tar"))
if not tar_paths:
    # Preserve the actual file listing if Samloader uses an unexpected name.
    tar_paths = [p for p in component_dir.iterdir() if p.is_file()]

all_members: list[tuple[str, str, int]] = []
extracted: list[Path] = []
for archive_path in tar_paths:
    if not archive_path.is_file():
        continue
    report.append(f"COMPONENT: {archive_path.name} ({archive_path.stat().st_size} bytes)")
    try:
        with tarfile.open(archive_path, mode="r:*") as tf:
            members = tf.getmembers()
            for member in members:
                all_members.append((archive_path.name, member.name, int(member.size)))
            targets = [
                m for m in members
                if m.isfile()
                and name_re.search(Path(m.name).name)
                and ext_re.search(Path(m.name).name)
            ]
            report.append(f"  TAR entries: {len(members)}; selected candidates: {len(targets)}")
            for member in targets:
                base = Path(member.name).name
                # Add a short component prefix to avoid filename collisions.
                component = archive_path.name.split("_", 1)[0].lower()
                out = selected / f"{component}__{base}"
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src, out.open("wb") as dst:
                    shutil.copyfileobj(src, dst, length=4 * 1024 * 1024)
                extracted.append(out)
                report.append(f"  SELECTED: {member.name} ({member.size} bytes)")
    except Exception as exc:
        report.append(f"  TAR READ ERROR: {type(exc).__name__}: {exc}")

(report_dir / "tar_members.tsv").write_text(
    "component\tmember\tsize_bytes\n" +
    "".join(f"{a}\t{b}\t{c}\n" for a, b, c in all_members),
    encoding="utf-8",
)
report.append("")

# Decompress selected Android LZ4 images.
raw_images: list[Path] = []
for path in list(extracted):
    if path.name.lower().endswith(".lz4"):
        out = path.with_suffix("")
        try:
            subprocess.run(["lz4", "-d", "-f", str(path), str(out)],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            raw_images.append(out)
            report.append(f"LZ4 OK: {path.name} -> {out.name} ({out.stat().st_size} bytes)")
        except Exception as exc:
            report.append(f"LZ4 ERROR: {path.name}: {exc}")
    elif path.suffix.lower() in {".img", ".bin"}:
        raw_images.append(path)

# Convert Android sparse images to raw images before partition unpacking.
normalized: list[Path] = []
for path in raw_images:
    try:
        with path.open("rb") as f:
            magic = f.read(4)
        if magic == bytes.fromhex("3aff26ed"):
            out = path.with_name(path.stem + ".raw.img")
            subprocess.run(["simg2img", str(path), str(out)], check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            normalized.append(out)
            report.append(f"SPARSE IMAGE converted: {path.name} -> {out.name}")
        else:
            normalized.append(path)
    except Exception as exc:
        report.append(f"IMAGE NORMALIZE ERROR: {path.name}: {exc}")

# If AP contains a dynamic super image, unpack the RF-relevant logical partitions.
super_images = [p for p in normalized if "super" in p.name.lower()]
for super_image in super_images:
    if shutil.which("lpunpack"):
        lp_dir.mkdir(parents=True, exist_ok=True)
        cmd = ["lpunpack", str(super_image), str(lp_dir)]
        try:
            subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            report.append(f"LPUNPACK OK: {super_image.name}")
            normalized.extend(p for p in lp_dir.iterdir() if p.is_file() and p.suffix == ".img")
        except Exception as exc:
            report.append(f"LPUNPACK ERROR: {exc}")
    else:
        report.append("LPUNPACK UNAVAILABLE: super image found but lpunpack is not installed.")

# Extract EROFS/ext4 filesystems read-only to a temporary directory.
fs_roots: list[tuple[str, Path]] = []
for image_path in normalized:
    lower = image_path.name.lower()
    partition = None
    for candidate in ("vendor_dlkm", "system_dlkm", "odm_dlkm", "vendor", "odm", "product", "system_ext", "system"):
        if candidate in lower:
            partition = candidate
            break
    if not partition:
        continue
    dest = work / "fs" / f"{partition}_{len(fs_roots)}"
    dest.mkdir(parents=True, exist_ok=True)
    file_info = subprocess.run(["file", "-b", str(image_path)], capture_output=True, text=True).stdout.strip()
    report.append(f"FILESYSTEM: {image_path.name}: {file_info}")
    try:
        if "EROFS" in file_info.upper():
            subprocess.run(["fsck.erofs", f"--extract={dest}", str(image_path)],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        elif "ext4" in file_info.lower():
            subprocess.run(["debugfs", "-R", f"rdump / {dest}", str(image_path)],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        else:
            report.append("  Not an identified EROFS/ext4 image; skipped filesystem extraction.")
            continue
        fs_roots.append((partition, dest))
        report.append(f"  READ-ONLY extraction OK: {dest.relative_to(work)}")
    except Exception as exc:
        report.append(f"  FILESYSTEM extraction error: {type(exc).__name__}: {exc}")


# Inspect the standalone DSP firmware filesystem and FAT-based modem containers.
# Proprietary firmware remains temporary and is never uploaded as an artifact.
dsp_image = next((p for p in normalized if p.name.lower().endswith("dspso.bin")), None)
if dsp_image:
    dsp_dest = work / "fs" / "dspso"
    dsp_dest.mkdir(parents=True, exist_ok=True)
    info = subprocess.run(["file", "-b", str(dsp_image)], capture_output=True, text=True).stdout.strip()
    report.append("")
    report.append(f"DSP FIRMWARE IMAGE: {dsp_image.name} ({dsp_image.stat().st_size} bytes)")
    report.append(f"  FORMAT: {info}")
    report.append(f"  SHA256: {hashlib.sha256(dsp_image.read_bytes()).hexdigest()}")
    try:
        if "ext4" in info.lower():
            subprocess.run(["debugfs", "-R", f"rdump / {dsp_dest}", str(dsp_image)],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            fs_roots.append(("dspso", dsp_dest))
            report.append(f"  READ-ONLY EXTRACTION OK: {dsp_dest.relative_to(work)}")
        else:
            report.append("  DSP image is not identified as ext4; filesystem extraction skipped.")
    except Exception as exc:
        report.append(f"  DSP filesystem extraction error: {type(exc).__name__}: {exc}")

for fat_image in [p for p in normalized if p.name.lower().endswith(("non-hlos.bin", "modem.bin"))]:
    info = subprocess.run(["file", "-b", str(fat_image)], capture_output=True, text=True).stdout.strip()
    report.append("")
    report.append(f"MODEM CONTAINER: {fat_image.name} ({fat_image.stat().st_size} bytes)")
    report.append(f"  FORMAT: {info}")
    report.append(f"  SHA256: {hashlib.sha256(fat_image.read_bytes()).hexdigest()}")
    if "FAT" not in info.upper() or not shutil.which("mdir") or not shutil.which("mcopy"):
        report.append("  FAT tools unavailable or format not recognized; extraction skipped.")
        continue
    dest = work / "fs" / fat_image.stem
    dest.mkdir(parents=True, exist_ok=True)
    try:
        listing = subprocess.run(["mdir", "-i", str(fat_image), "::/"],
                                 check=True, capture_output=True, text=True).stdout
        report.append("  ROOT DIRECTORY:")
        report.extend("    " + line[:240] for line in listing.splitlines()[:100])
        subprocess.run(["mcopy", "-s", "-i", str(fat_image), "::/*", str(dest) + "/"],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        fs_roots.append((fat_image.stem, dest))
        report.append(f"  READ-ONLY EXTRACTION OK: {dest.relative_to(work)}")
    except Exception as exc:
        report.append(f"  FAT extraction error: {type(exc).__name__}: {exc}")

report.append("")
report.append("PARTITION IMAGE INVENTORY")
for p in sorted(set(normalized)):
    try:
        info = subprocess.run(["file", "-b", str(p)], capture_output=True, text=True).stdout.strip()
        report.append(f"  {p.name}\t{p.stat().st_size}\t{info}")
    except Exception:
        pass

# Search extracted filesystem trees for tuner, modem, RF, FM and CDSP evidence.
keywords = re.compile(
    r"\b(dvb(?:[-_ ]?[ths][0-9x]*)?|siano|rtc6226|bt_fm_slim|fm_dl|fmradio|"
    r"ifmhci|vendor\.qti\.hardware\.fm|tuner|radio|adsprpc|fastrpc|cdsprpc|"
    r"cdsp|rfsa|qrtr|raw.?iq|iq.?sample|rf.?capture)\b",
    re.I,
)
name_keywords = re.compile(
    r"(dvb|siano|rtc6226|bt_fm|fm|radio|tuner|cdsp|adsprpc|fastrpc|rfsa|qrtr|modem|"
    r"modules\.load|modules\.dep)",
    re.I,
)
text_suffixes = {".rc", ".sh", ".xml", ".conf", ".prop", ".te", ".cil", ".txt", ".json", ".ini", ".mk"}
file_count = 0
for partition, root in fs_roots:
    report.append("")
    report.append(f"FILESYSTEM CONTENTS: {partition}")
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if name_keywords.search(rel):
            report.append(f"  PATH: {partition}/{rel}")
        if path.suffix.lower() in text_suffixes and path.stat().st_size <= 2_000_000:
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            matched = []
            for n, line in enumerate(content.splitlines(), 1):
                if keywords.search(line):
                    matched.append((n, line.strip()[:360]))
                    if len(matched) >= 20:
                        break
            if matched:
                file_count += 1
                report.append(f"  TEXT MATCHES: {partition}/{rel}")
                for n, line in matched:
                    report.append(f"    L{n}: {line}")
        # Analyze only explicitly relevant binaries; do not dump arbitrary blobs.
        if path.suffix.lower() in {".so", ".ko", ".mbn", ".mdt", ".elf", ".bin"} and (name_keywords.search(path.name) or partition in {"dspso", "bl__non-hlos", "cp__modem"}):
            report.append(f"  BINARY: {partition}/{rel} ({path.stat().st_size} bytes)")
            report.append(f"    SHA256: {hashlib.sha256(path.read_bytes()).hexdigest()}")
            if shutil.which("strings"):
                try:
                    out = subprocess.run(["strings", "-a", "-n", "6", str(path)], capture_output=True, text=True).stdout
                    matched = [ln.strip()[:240] for ln in out.splitlines() if keywords.search(ln)]
                    for line in matched[:35]:
                        report.append(f"    STR: {line}")
                except Exception:
                    pass
            if path.name == "libcdsprpc.so" and shutil.which("readelf"):
                out = subprocess.run(["readelf", "-Ws", str(path)], capture_output=True, text=True).stdout
                syms = [ln.strip() for ln in out.splitlines()
                        if re.search(r"remote_handle|remote_session|fastrpc|rpcmem|dsp_cap|capability", ln, re.I)]
                for line in syms[:80]:
                    report.append(f"    ELF-SYM: {line[:300]}")

# Explicit module inventory and relevant kernel-module list.
report.append("")
report.append("KERNEL MODULE INVENTORY")
for partition, root in fs_roots:
    for path in sorted(root.rglob("*.ko*")):
        rel = path.relative_to(root).as_posix()
        report.append(f"  {partition}/{rel}")
        if name_keywords.search(path.name):
            report.append(f"    SHA256: {hashlib.sha256(path.read_bytes()).hexdigest()}")

# Summary indicators, qualified by extraction success.
all_text = "\n".join(report)
report.append("")
report.append("EVIDENCE SUMMARY (absence means not found in the extracted partitions, not a proof of non-existence)")
report.append(f"  Extracted filesystems: {len(fs_roots)}")
report.append(f"  Text files with RF/CDSP keyword hits: {file_count}")
report.append(f"  CDSP/FastRPC-related evidence present in report: {'yes' if re.search(r'cdsprpc|fastrpc|adsprpc|cdsp', all_text, re.I) else 'no'}")
report.append(f"  DVB/FM/tuner-specific evidence present in report: {'yes' if re.search(r'dvb|siano|rtc6226|bt_fm_slim|fm_dl|tuner|IFmHci', all_text, re.I) else 'no'}")
report.append("  A software CDSP transport or DSP skeleton is not, by itself, evidence of an RF/IQ acquisition path.")


# Deep-dive: preserve exact FM startup, device-node policy, SELinux rules and HIDL command surface.
report.append("")
report.append("DEEP DIVE: FM STARTUP / DEVICE NODES / SELINUX / IFmHci")
important_names = re.compile(
    r"(init\.qti\.fm\.sh|init\.qti\.fm\.rc|ueventd\.rc|vendor_sepolicy|"
    r"plat_sepolicy|sepolicy\.cil|file_contexts|vendor\.qti\.hardware\.fm|"
    r"ftm_fm_lib|libfmpal|bt_fm_slim)",
    re.I,
)
policy_terms = re.compile(
    r"(fm|radio|bt_fm|slim|fastrpc|adsprpc|cdsprpc|hwbinder|hwservice|"
    r"device|dev_type|chr_file|allow |neverallow|type_transition|"
    r"vendor_qti|hal_fm)",
    re.I,
)
fm_binary_terms = re.compile(
    r"(HCI_FM|FM_|/dev/|slim|radio|transport|recv|transmit|tune|seek|"
    r"rds|audio|ioctl|open\\(|read\\(|write\\(|socket|helium)",
    re.I,
)
for partition, root in fs_roots:
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        low = rel.lower()
        # Full source text for the FM init path and ueventd declarations.
        if low.endswith(("init.qti.fm.sh", "init.qti.fm.rc")) or low.endswith("ueventd.rc"):
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
                report.append(f"  FULL CONFIG: {partition}/{rel}")
                report.extend(f"    {i}: {line[:500]}" for i, line in enumerate(content.splitlines(), 1))
            except Exception as exc:
                report.append(f"  CONFIG READ ERROR: {partition}/{rel}: {exc}")
        # Relevant SELinux policy declarations and file labels.
        if ("/selinux/" in ("/" + low) or low.endswith((".cil", ".te"))) and path.stat().st_size <= 12_000_000:
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
                hits = [(i, line.strip()) for i, line in enumerate(content.splitlines(), 1)
                        if policy_terms.search(line)]
                if hits:
                    report.append(f"  SELINUX POLICY: {partition}/{rel}")
                    report.extend(f"    L{i}: {line[:600]}" for i, line in hits[:500])
            except Exception:
                pass
        # Exact exported/dynamic symbols and FM command strings from the relevant ELF files.
        if path.suffix.lower() == ".so" and re.search(
            r"(vendor\.qti\.hardware\.fm|ftm_fm_lib|libfmpal)", path.name, re.I
        ):
            report.append(f"  FM ELF ANALYSIS: {partition}/{rel}")
            if shutil.which("readelf"):
                out = subprocess.run(["readelf", "-Ws", str(path)], capture_output=True, text=True).stdout
                syms = [line.strip() for line in out.splitlines()
                        if re.search(r"(IFmHci|fm_|hci|radio|tune|seek|recv|send|callback)", line, re.I)]
                report.extend(f"    ELF-SYM: {line[:400]}" for line in syms[:300])
                dyn = subprocess.run(["readelf", "-d", str(path)], capture_output=True, text=True).stdout
                needed = [line.strip() for line in dyn.splitlines() if "NEEDED" in line]
                report.extend(f"    ELF-NEEDED: {line[:300]}" for line in needed[:100])
            if shutil.which("strings"):
                out = subprocess.run(["strings", "-a", "-n", "4", str(path)],
                                     capture_output=True, text=True).stdout
                hits = [line.strip() for line in out.splitlines() if fm_binary_terms.search(line)]
                report.extend(f"    FM-STR: {line[:400]}" for line in hits[:500])

(report_dir / "RF_CDSP_AUDIT.txt").write_text("\n".join(report) + "\n", encoding="utf-8")
