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
import struct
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
    r"radio|rf|firmware|uefi)",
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

# Inspect the exact Android boot-image kernel for a built-in Iris FM transport.
# radio_iris_transport may be built into Image rather than shipped as a .ko;
# absence from vendor_dlkm/system_dlkm alone is therefore not conclusive.
report.append("")
report.append("EXACT BOOT KERNEL FM TRANSPORT INSPECTION")
boot_images = [p for p in normalized if re.search(r"(?:^|__)boot\.img$", p.name.lower()) and "vendor_boot" not in p.name.lower() and "init_boot" not in p.name.lower()]
if not boot_images:
    report.append("BOOT IMAGE: no standalone boot.img was extracted; built-in transport status remains unresolved.")
else:
    for boot_image in boot_images:
        try:
            with boot_image.open("rb") as fh:
                hdr = fh.read(64)
            if hdr[:8] != b"ANDROID!":
                report.append(f"BOOT IMAGE: {boot_image.name} does not have Android boot magic; skipped.")
                continue
            kernel_size = int.from_bytes(hdr[8:12], "little")
            header_version = int.from_bytes(hdr[40:44], "little")
            page_size = 4096 if header_version >= 3 else int.from_bytes(hdr[36:40], "little")
            if page_size < 2048 or page_size > 65536 or kernel_size <= 0 or page_size + kernel_size > boot_image.stat().st_size:
                report.append(f"BOOT IMAGE: implausible header values (version={header_version}, page={page_size}, kernel={kernel_size}); skipped.")
                continue
            kernel_path = work / f"{boot_image.stem}_kernel.bin"
            with boot_image.open("rb") as src, kernel_path.open("wb") as dst:
                src.seek(page_size)
                dst.write(src.read(kernel_size))
            report.append(f"BOOT KERNEL: {boot_image.name}; header_version={header_version}; page_size={page_size}; kernel_size={kernel_size}; extracted={kernel_path.name}")
            report.append("  FILE: " + subprocess.run(["file", "-b", str(kernel_path)], capture_output=True, text=True).stdout.strip())
            raw = kernel_path.read_bytes()
            terms = re.compile(r"(radio_iris_transport|fmsmd_set|APPS_FM|SMD_APPS_WCNSS|radio[-_]iris|irisradio|iris_fm|radio_hci_|hci_fm|Qualcomm FM Radio|FM Radio Transceiver|radio0|V4L2_CID_PRIVATE_IRIS|CONFIG_RADIO_IRIS_TRANSPORT|CONFIG_MEDIA_RADIO|CONFIG_RADIO_IRIS|CONFIG_BTFM_SLIM|hci_uart_qca|qca_serdev_driver|qcom,wcn3990-bt|CONFIG_BT_HCIUART|CONFIG_BT_QCA|hci_qca)", re.I)
            strings_out = subprocess.run(["strings", "-a", "-n", "5", str(kernel_path)], capture_output=True, text=True).stdout if shutil.which("strings") else ""
            hits = [line.strip() for line in strings_out.splitlines() if terms.search(line)]
            report.append(f"  FM KERNEL STRING HITS: {len(hits)}")
            report.extend("    STR: " + line[:300] for line in hits[:200])
            # Extract CONFIG_IKCONFIG if the kernel embeds it.
            start = raw.find(b"IKCFG_ST")
            end = raw.find(b"IKCFG_ED", start + 8) if start >= 0 else -1
            if start >= 0 and end > start:
                try:
                    import gzip
                    config = gzip.decompress(raw[start + 8:end]).decode("utf-8", "replace")
                    report.append("  EMBEDDED KERNEL CONFIG: found")
                    cfg_hits = [line for line in config.splitlines() if re.search(r"(CONFIG_(MEDIA_RADIO|VIDEO_V4L2|VIDEO_DEV|RADIO_IRIS|RADIO_IRIS_TRANSPORT|BTFM_SLIM|MEDIA_SUPPORT|BT|BT_HCIUART|BT_QCA)|# CONFIG_(MEDIA_RADIO|VIDEO_V4L2|VIDEO_DEV|RADIO_IRIS|RADIO_IRIS_TRANSPORT|BTFM_SLIM|MEDIA_SUPPORT|BT|BT_HCIUART|BT_QCA))", line)]
                    report.extend("    CONFIG: " + line for line in cfg_hits[:100])
                except Exception as exc:
                    report.append(f"  EMBEDDED KERNEL CONFIG: marker found but decompression failed: {exc}")
            else:
                report.append("  EMBEDDED KERNEL CONFIG: IKCONFIG_ST/IKCFG_ED markers not found; config flags remain unresolved from this image.")
            if any("radio_iris_transport" in line.lower() or "fmsmd_set" in line.lower() for line in hits):
                report.append("  INTERPRETATION: kernel image contains Iris transport identifiers; this is evidence of compiled code/strings, but registration and runtime SMD channel availability still require source/config correlation.")
            else:
                report.append("  INTERPRETATION: no Iris transport identifiers were found in the extracted kernel strings; this is not absolute proof of absence if code/data were optimized or encoded.")
        except Exception as exc:
            report.append(f"BOOT KERNEL INSPECTION ERROR: {type(exc).__name__}: {exc}")


# Decode the exact DTBO table and inspect every overlay for FM/radio/tuner nodes.
# This is read-only and does not apply or modify any overlay.
report.append("")
report.append("EXACT DTBO DEVICE-TREE OVERLAY INSPECTION")
dtbo_images = [p for p in normalized if "dtbo" in p.name.lower() and p.is_file()]
if not dtbo_images:
    report.append("DTBO: no normalized DTBO image found.")
for dtbo in dtbo_images:
    try:
        data = dtbo.read_bytes()
        if len(data) < 32:
            raise ValueError("image shorter than DT table header")
        magic, total, hsize, esize, count, entries_off, page_size, version = struct.unpack_from(">8I", data, 0)
        report.append(f"DTBO: {dtbo.name}; magic=0x{magic:08x}; total={total}; header={hsize}; entry_size={esize}; entries={count}; entries_offset={entries_off}; page_size={page_size}; version={version}")
        if magic != 0xD7B7AB1E or hsize < 32 or esize < 32 or count > 512 or entries_off + esize * count > len(data):
            raise ValueError("invalid DT table header or entry bounds")
        for idx in range(count):
            off = entries_off + idx * esize
            vals = struct.unpack_from(">8I", data, off)
            dt_size, dt_off, dt_id, dt_rev, c0, c1, c2, c3 = vals
            if dt_size <= 0 or dt_off + dt_size > len(data):
                report.append(f"  ENTRY[{idx}]: invalid bounds size={dt_size} offset={dt_off}")
                continue
            blob = data[dt_off:dt_off + dt_size]
            tag_hits = sorted(set(re.findall(
                rb"[A-Za-z0-9,._+@/-]{4,}", blob
            )))
            terms = re.compile(rb"(fm|radio|iris|tuner|dvb|siano|rtc6226|wcnss|wcn3990|bluetooth|slim)", re.I)
            hits = [x.decode("ascii", "replace") for x in tag_hits if terms.search(x)]
            report.append(f"  ENTRY[{idx}]: size={dt_size}; offset={dt_off}; id={dt_id}; rev={dt_rev}; custom={[c0,c1,c2,c3]}; relevant_strings={len(hits)}")
            report.extend("    STR: " + x[:240] for x in hits[:100])
            if shutil.which("dtc"):
                blob_path = work / f"dtbo_overlay_{idx}.dtb"
                dts_path = work / f"dtbo_overlay_{idx}.dts"
                blob_path.write_bytes(blob)
                proc = subprocess.run(["dtc", "-I", "dtb", "-O", "dts", "-o", str(dts_path), str(blob_path)],
                                      capture_output=True, text=True)
                report.append(f"    DTC_DECOMPILE: exit={proc.returncode}")
                if proc.returncode == 0:
                    lines = dts_path.read_text(errors="replace").splitlines()
                    selected = [ln.strip() for ln in lines if re.search(r"fm|radio|iris|tuner|dvb|siano|rtc6226|wcnss|wcn3990|bluetooth|slim", ln, re.I)]
                    report.append(f"    DTS_RELEVANT_LINES: {len(selected)}")
                    report.extend("      " + ln[:400] for ln in selected[:160])
                    # Resolve the full node path for each RF/audio-related property.
                    node_stack = []
                    for line_no, line in enumerate(lines):
                        stripped = line.strip()
                        if stripped.endswith("{"):
                            node_stack.append(stripped[:-1].strip())
                        if re.search(r"qcom,wcn-btfm|radio|iris|tuner|dvb|siano|rtc6226|wcn3990", stripped, re.I):
                            report.append(f"    DTS_NODE_PATH line={line_no+1}: /{'/'.join(node_stack)}")
                            lo, hi = max(0, line_no-5), min(len(lines), line_no+6)
                            report.extend(f"      CONTEXT[{n+1}]: {lines[n].strip()[:400]}" for n in range(lo, hi))
                        if stripped == "};" and node_stack:
                            node_stack.pop()
                elif proc.stderr:
                    report.append("    DTC_ERROR: " + proc.stderr[:1200].replace("\n", " "))
    except Exception as exc:
        report.append(f"DTBO INSPECTION ERROR: {type(exc).__name__}: {exc}")


# Inspect base DTB payloads independently of DTBO overlays. Android vendor_boot
# commonly carries one or more concatenated flattened device trees; scan the
# complete image for FDT magic so header-version/layout differences do not hide
# the payload. Also inspect standalone dtb.img and other extracted DTB containers.
report.append("")
report.append("BASE DEVICE TREE INSPECTION: vendor_boot / dtb.img")
base_candidates = [p for p in normalized if (
    "vendor_boot" in p.name.lower() or re.search(r"(?:^|__)dtb(?:\.img)?$", p.name.lower())
) and p.is_file()]
if not base_candidates:
    report.append("BASE DTB: no vendor_boot.img or standalone dtb image was extracted.")
for base_image in base_candidates:
    try:
        data = base_image.read_bytes()
        report.append(f"BASE CONTAINER: {base_image.name}; size={len(data)} bytes")
        if data[:8] == b"VNDRBOOT":
            hv = struct.unpack_from("<I", data, 8)[0] if len(data) >= 12 else -1
            report.append(f"  VENDOR_BOOT HEADER: version={hv}")
            if len(data) >= 16:
                report.append(f"  VENDOR_BOOT PAGE_SIZE: {struct.unpack_from('<I', data, 12)[0]}")
        offsets = []
        cursor = 0
        magic = bytes.fromhex("d00dfeed")
        while True:
            off = data.find(magic, cursor)
            if off < 0:
                break
            cursor = off + 4
            if off + 8 > len(data):
                continue
            total = struct.unpack_from(">I", data, off + 4)[0]
            if 40 <= total <= 64 * 1024 * 1024 and off + total <= len(data):
                offsets.append((off, total))
        if not offsets:
            report.append("  FDT SCAN: no bounded FDT magic/header found.")
            continue
        report.append(f"  FDT SCAN: {len(offsets)} bounded DTB payload(s) found.")
        for idx, (off, size) in enumerate(offsets):
            blob = data[off:off + size]
            dtb_path = work / f"{base_image.stem}_base_dtb_{idx}.dtb"
            dts_path = work / f"{base_image.stem}_base_dtb_{idx}.dts"
            dtb_path.write_bytes(blob)
            strings = sorted(set(re.findall(rb"[A-Za-z0-9,._+@/-]{4,}", blob)))
            terms = re.compile(rb"(fm|radio|iris|tuner|dvb|siano|rtc6226|wcnss|wcn3990|bluetooth|slim|remoteproc|smd|qcom)", re.I)
            hits = [x.decode("ascii", "replace") for x in strings if terms.search(x)]
            report.append(f"  BASE_DTB[{idx}]: offset={off}; size={size}; relevant_strings={len(hits)}")
            report.extend("    STR: " + x[:260] for x in hits[:140])
            if shutil.which("dtc"):
                proc = subprocess.run(["dtc", "-I", "dtb", "-O", "dts", "-o", str(dts_path), str(dtb_path)],
                                      capture_output=True, text=True)
                report.append(f"    BASE_DTC_DECOMPILE: exit={proc.returncode}")
                if proc.returncode == 0:
                    lines = dts_path.read_text(errors="replace").splitlines()
                    selected = [ln.strip() for ln in lines if re.search(
                        r"fm|radio|iris|tuner|dvb|siano|rtc6226|wcnss|wcn3990|bluetooth|slim|remoteproc|smd|qcom|gpio|regulator|clock",
                        ln, re.I)]
                    report.append(f"    BASE_DTS_RELEVANT_LINES: {len(selected)}")
                    report.extend("      " + ln[:420] for ln in selected[:260])
                    # Capture complete UART/BT node context and ancestry, not only strings.
                    report.append("    BASE_DTS_WCN_UART_NODE_CONTEXT")
                    stack = []
                    for line_no, line in enumerate(lines):
                        stripped = line.strip()
                        if stripped.endswith("{"):
                            stack.append(stripped[:-1].strip())
                        if re.search(r"bt_wcn3990|qcom,wcn3990-bt|qup_uart@|serial@|bluetooth\s*\{", stripped, re.I):
                            report.append(f"      NODE line={line_no+1}: /{'/'.join(stack)}")
                            lo, hi = max(0, line_no-12), min(len(lines), line_no+30)
                            report.extend(f"        DTS[{n+1}]: {lines[n].strip()[:500]}" for n in range(lo, hi))
                        if stripped == "};" and stack:
                            stack.pop()
                elif proc.stderr:
                    report.append("    BASE_DTC_ERROR: " + proc.stderr[:1600].replace("\\n", " "))
    except Exception as exc:
        report.append(f"BASE DTB INSPECTION ERROR: {type(exc).__name__}: {exc}")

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
    r"rds|audio|ioctl|open\(|read\(|write\(|socket|helium)",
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



# Exact target-binary analysis: bt_fm_slim.ko from the Android 16 vendor_dlkm image.
# This is performed on the extracted proprietary module in the ephemeral runner;
# only textual metadata, hashes and selected disassembly are published.
report.append("")
report.append("EXACT TARGET MODULE ANALYSIS: vendor_dlkm/lib/modules/bt_fm_slim.ko")
bt_modules = []
for partition, root in fs_roots:
    if partition != "vendor_dlkm":
        continue
    for candidate in root.rglob("bt_fm_slim.ko"):
        if candidate.is_file():
            bt_modules.append(candidate)

if not bt_modules:
    report.append("RESULT: exact bt_fm_slim.ko was not found in the extracted vendor_dlkm filesystem.")
    report.append("Check the partition extraction and tar member inventory; no substitute public module was analyzed.")
else:
    for module_index, module in enumerate(bt_modules, 1):
        digest = hashlib.sha256(module.read_bytes()).hexdigest()
        report.append(f"MODULE[{module_index}]: {module.relative_to(module.parents[4]) if len(module.parents) > 4 else module}")
        report.append(f"  SIZE: {module.stat().st_size} bytes")
        report.append(f"  SHA256: {digest}")
        report.append(f"  FILE: {subprocess.run(['file', '-b', str(module)], capture_output=True, text=True).stdout.strip()}")

        def module_tool(label: str, argv: list[str], limit: int = 30000) -> str:
            if not shutil.which(argv[0]):
                report.append(f"  {label}: TOOL UNAVAILABLE ({argv[0]})")
                return ""
            proc = subprocess.run(argv, capture_output=True, text=True, errors="replace")
            output = (proc.stdout or "") + (("\n[stderr]\n" + proc.stderr) if proc.stderr else "")
            report.append(f"  {label}: exit={proc.returncode}")
            if output:
                lines = output.splitlines()
                report.extend("    " + line[:500] for line in lines[:limit])
                if len(lines) > limit:
                    report.append(f"    ... truncated {len(lines) - limit} lines")
            return proc.stdout or ""

        # ELF identity, section layout, complete symbol table and relocation references.
        module_tool("ELF HEADER", ["readelf", "-hW", str(module)], 100)
        module_tool("ELF SECTIONS", ["readelf", "-SW", str(module)], 250)
        sym_text = module_tool("ELF SYMBOL TABLE (defined exports + undefined imports)",
                               ["readelf", "-Ws", str(module)], 1200)
        module_tool("ELF RELOCATIONS (SlimBus/ASoC/qDSP call sites)",
                    ["readelf", "-rW", str(module)], 1600)

        # A compact classification is easier to audit than relying on symbol names alone.
        symbol_lines = [ln.strip() for ln in sym_text.splitlines()
                        if re.search(r"\b(FUNC|OBJECT)\b", ln)]
        defined = [ln for ln in symbol_lines if re.search(r"\bGLOBAL\b|\bWEAK\b", ln) and not re.search(r"\bUND\b", ln)]
        undefined = [ln for ln in symbol_lines if re.search(r"\bUND\b", ln)]
        report.append(f"  SYMBOL COUNTS: function/object={len(symbol_lines)}; defined global/weak={len(defined)}; undefined imports={len(undefined)}")
        report.append("  DEFINED GLOBAL/WEAK SYMBOLS:")
        report.extend("    " + ln[:500] for ln in defined[:500])
        report.append("  UNDEFINED IMPORTS:")
        report.extend("    " + ln[:500] for ln in undefined[:500])

        # Demangled disassembly: focus on the requested methods and all likely data-path hooks.
        disasm = ""
        for tool_name in ("llvm-objdump", "aarch64-linux-gnu-objdump", "objdump"):
            if shutil.which(tool_name):
                proc = subprocess.run([tool_name, "-drwC", str(module)],
                                      capture_output=True, text=True, errors="replace")
                if proc.stdout:
                    disasm = proc.stdout
                    report.append(f"  DISASSEMBLER: {tool_name}; exit={proc.returncode}")
                    break
        if not disasm:
            report.append("  DISASSEMBLY: unavailable (no compatible objdump output).")
        else:
            dis_lines = disasm.splitlines()
            focus = re.compile(
                r"<[^>]*(?:btfm_slim_ioctl|btfm_slim_dai_prepare|btfm_slim_enable_ch|"
                r"btfm_slim_dai_startup|btfm_slim_hw_init|btfm_slim_read|btfm_slim_write|"
                r"btfm_slim_dai_shutdown|btfm_slim_dai_hw_params)[^>]*>:",
                re.I,
            )
            starts = [i for i, line in enumerate(dis_lines) if focus.search(line)]
            if starts:
                report.append("  FOCUSED FUNCTION DISASSEMBLY:")
                for pos, start in enumerate(starts):
                    end = starts[pos + 1] if pos + 1 < len(starts) else min(len(dis_lines), start + 220)
                    # Keep each requested function bounded, but include relocations and call targets.
                    chunk = dis_lines[start:min(end, start + 220)]
                    report.append("    --- " + dis_lines[start].strip() + " ---")
                    report.extend("    " + line[:500] for line in chunk[:220])
            else:
                report.append("  FOCUSED FUNCTION DISASSEMBLY: named functions not present in disassembler labels (possibly stripped/inlined).")
                interesting = re.compile(r"btfm_slim|slim.*(read|write|xfer|port|channel)|"
                                          r"(read|write|xfer|port|channel).*slim|"
                                          r"snd_soc|snd_pcm|dma|q6|dsp|qcom", re.I)
                hits = [ln for ln in dis_lines if interesting.search(ln)]
                report.extend("    " + ln[:500] for ln in hits[:500])

        # Detect callback tables and byte-stream operations using symbols, relocations and strings.
        str_text = module_tool("RELEVANT STRINGS",
                               ["strings", "-a", "-n", "4", str(module)], 6000)
        relevant_strings = [ln.strip() for ln in str_text.splitlines()
                            if re.search(r"(read|write|mmap|ioctl|slim|slimbus|pcm|capture|"
                                         r"q6|qdsp|dsp|audio|channel|port|btfm|FM)", ln, re.I)]
        report.append("  DATA-PATH STRING HITS:")
        report.extend("    " + ln[:400] for ln in relevant_strings[:400])

        # If module metadata is available alongside the .ko, capture dependency/alias/load clues.
        for meta_name in ("modules.dep", "modules.alias", "modules.load", "modules.softdep"):
            for meta in module.parents[0].rglob(meta_name):
                try:
                    lines = meta.read_text(encoding="utf-8", errors="ignore").splitlines()
                    hits = [ln.strip() for ln in lines if "bt_fm_slim" in ln]
                    if hits:
                        report.append(f"  MODULE METADATA {meta_name}:")
                        report.extend("    " + ln[:500] for ln in hits[:100])
                except Exception:
                    pass

        # Explicitly avoid claiming raw-IQ based on PCM capture or a control-only character device.
        report.append("  ANALYSIS NOTES:")
        report.append("    readelf's defined/undefined symbols and relocation table identify the module's link-time interface.")
        report.append("    ASoC DAI/PCM capture and SlimBus channel operations indicate audio transport, not raw RF/IQ.")
        report.append("    Presence of ioctl alone does not establish a byte-stream interface; read/write/mmap callbacks must be proven from the exact module's fops or disassembly.")
        report.append("    If symbols are stripped or relocations do not expose callback tables, callback classification remains unresolved rather than inferred from a different kernel build.")



# Exact FM-to-Bluetooth transport audit: inspect the target QTI Bluetooth HAL,
# FM HAL implementation, their dynamic link interface, and overlay UART wiring.
report.append("")
report.append("DEEP DIVE: EXACT QTI BLUETOOTH HAL / FM HAL DATAHANDLER / DTBO UART BINDING")
bt_impl_names = re.compile(r"android\.hardware\.bluetooth@1\.0-impl-qti\.so$", re.I)
fm_impl_names = re.compile(r"vendor\.qti\.hardware\.fm@1\.0-impl\.so$", re.I)
target_elfs = []
for partition, root in fs_roots:
    for path in sorted(root.rglob("*.so")):
        if bt_impl_names.search(path.name) or fm_impl_names.search(path.name):
            target_elfs.append((partition, path, "BT_QTI_IMPL" if bt_impl_names.search(path.name) else "FM_IMPL"))

for partition, path, kind in target_elfs:
    report.append(f"TARGET ELF: {kind}: {partition}/{path.relative_to(next(root for part, root in fs_roots if part == partition))}")
    report.append(f"  SIZE: {path.stat().st_size}; SHA256: {hashlib.sha256(path.read_bytes()).hexdigest()}")
    if shutil.which("readelf"):
        dyn = subprocess.run(["readelf", "-dW", str(path)], capture_output=True, text=True).stdout
        report.append("  DYNAMIC NEEDED:")
        report.extend("    " + ln.strip()[:400] for ln in dyn.splitlines() if "NEEDED" in ln)
        syms = subprocess.run(["readelf", "-Ws", str(path)], capture_output=True, text=True).stdout
        selected_syms = [ln.strip() for ln in syms.splitlines()
                         if re.search(r"(DataHandler|FmHci|sendData|SendData|Init|Open|IBluetoothHci|IFmHci|BluetoothHci|hci)", ln, re.I)]
        report.append(f"  SELECTED ELF SYMBOLS: {len(selected_syms)}")
        report.extend("    " + ln[:500] for ln in selected_syms[:300])
        relocs = subprocess.run(["readelf", "-rW", str(path)], capture_output=True, text=True).stdout
        selected_relocs = [ln.strip() for ln in relocs.splitlines()
                           if re.search(r"(DataHandler|sendData|SendData|FmHci|BluetoothHci|hci)", ln, re.I)]
        report.append(f"  SELECTED RELOCATIONS: {len(selected_relocs)}")
        report.extend("    " + ln[:500] for ln in selected_relocs[:300])
        if shutil.which("c++filt"):
            demangled = subprocess.run(["c++filt"], input="\n".join(selected_syms),
                                       capture_output=True, text=True).stdout
            report.append("  DEMANGLED SELECTED SYMBOLS:")
            report.extend("    " + ln[:500] for ln in demangled.splitlines()[:300])
    if shutil.which("strings"):
        st = subprocess.run(["strings", "-a", "-n", "4", str(path)],
                            capture_output=True, text=True).stdout
        hits = [ln.strip() for ln in st.splitlines()
                if re.search(r"(DataHandler|sendData|SendData|FmHci|IBluetoothHci|IFmHci|"
                             r"(/dev/tty|/dev/uart|hci_uart|bt_vendor|libbt-hci|"
                             r"UART|SMD|FM command|FM_Tx|HCI))", ln, re.I)]
        report.append(f"  TRANSPORT STRINGS: {len(hits)}")
        report.extend("    " + ln[:500] for ln in hits[:500])
    # Function-level disassembly: call targets and relocations reveal whether the
    # FM-facing DataHandler path opens an independent transport or delegates to BT HAL.
    disasm = ""
    for tool_name in ("llvm-objdump", "aarch64-linux-gnu-objdump", "objdump"):
        if shutil.which(tool_name):
            proc = subprocess.run([tool_name, "-drwC", str(path)],
                                  capture_output=True, text=True, errors="replace")
            if proc.stdout:
                disasm = proc.stdout
                report.append(f"  DISASSEMBLER: {tool_name}; exit={proc.returncode}")
                break
    if disasm:
        lines = disasm.splitlines()
        focus = re.compile(r"<[^>]*(DataHandler|sendData|SendData|FmHci|BluetoothHci|Open|Init)[^>]*>:", re.I)
        starts = [i for i, ln in enumerate(lines) if focus.search(ln)]
        report.append(f"  FOCUSED FUNCTION LABELS: {len(starts)}")
        for idx, start in enumerate(starts[:35]):
            end = starts[idx + 1] if idx + 1 < len(starts) else min(len(lines), start + 100)
            chunk = lines[start:min(end, start + 100)]
            report.append("    --- " + lines[start].strip()[:300] + " ---")
            report.extend("    " + ln[:500] for ln in chunk[:100])
    else:
        report.append("  DISASSEMBLY: unavailable.")

# Targeted symbol disassembly: the broad objdump pass can omit labels for
# alias/thunk symbols or bury requested methods among template instantiations.
# Disassemble each exact defined function by its ELF mangled symbol, retaining
# relocations and the complete function body. Proprietary ELF files stay ephemeral.
report.append("")
report.append("TARGETED MACHINE-CODE DISASSEMBLY: FM <-> BLUETOOTH DATA PATH")
target_specs = {
    "BT_QTI_IMPL": [
        ("DataHandler::Init", r"DataHandler4Init"),
        ("DataHandler::Open", r"DataHandler4Open"),
        ("DataHandler::SendData", r"DataHandler8SendData"),
        ("UartController::Init", r"UartController4Init"),
        ("HciUartTransport::OpenUart", r"HciUartTransport8OpenUart"),
        ("HciUartTransport::InitTransport", r"HciUartTransport13InitTransport"),
        ("HciUartTransport::ConfigUart", r"HciUartTransport10ConfigUart"),
        ("HciUartTransport::Init", r"HciUartTransport4Init"),
    ],
    "FM_IMPL": [
        ("FmHci::initialize", r"FmHci10initialize"),
        ("FmHci::sendDataToController", r"FmHci20sendDataToController"),
    ],
}
for partition, root in fs_roots:
    for path in sorted(root.rglob("*.so")):
        kind = ("BT_QTI_IMPL" if bt_impl_names.search(path.name)
                else "FM_IMPL" if fm_impl_names.search(path.name) else None)
        if not kind:
            continue
        report.append(f"TARGETED ELF: {kind}: {path}")
        syms = subprocess.run(["readelf", "-Ws", str(path)],
                              capture_output=True, text=True, errors="replace").stdout
        if kind == "BT_QTI_IMPL":
            # Resolve the literal path loaded by InitTransport at the exact ELF VA.
            va = 0x2c36f
            try:
                ph = subprocess.run(["readelf", "-lW", str(path)], capture_output=True, text=True, errors="replace").stdout
                resolved = False
                for pl in ph.splitlines():
                    m = re.match(r"\\s*LOAD\\s+0x([0-9a-fA-F]+)\\s+0x([0-9a-fA-F]+)\\s+0x([0-9a-fA-F]+)\\s+0x([0-9a-fA-F]+)\\s+0x([0-9a-fA-F]+)", pl)
                    if not m:
                        continue
                    off, vaddr, paddr, filesz, memsz = (int(x, 16) for x in m.groups())
                    if vaddr <= va < vaddr + filesz:
                        pos = off + (va - vaddr)
                        raw = path.read_bytes()[pos:pos+256]
                        literal = raw.split(b"\\0", 1)[0].decode("utf-8", "backslashreplace")
                        report.append(f"  INITTRANSPORT_PATH_STRING: VA=0x{va:x}; file_offset=0x{pos:x}; value={literal!r}; raw={raw[:96].hex()}")
                        resolved = True
                        break
                if not resolved:
                    # Fallback: GNU objdump resolves section-backed virtual addresses
                    # even when readelf's PT_LOAD textual layout differs by binutils version.
                    for objtool in ("aarch64-linux-gnu-objdump", "objdump"):
                        if not shutil.which(objtool):
                            continue
                        dump = subprocess.run([objtool, "-s", f"--start-address=0x{va:x}",
                                                f"--stop-address=0x{va+96:x}", str(path)],
                                               capture_output=True, text=True, errors="replace")
                        report.append(f"  INITTRANSPORT_PATH_OBJDUMP ({objtool}):")
                        report.extend("    " + ln[:400] for ln in dump.stdout.splitlines()[:30])
                        if dump.stdout and re.search(r"^\\s*[0-9a-f]+\\s", dump.stdout, re.M):
                            break
                    report.append(f"  INITTRANSPORT_PATH_STRING: VA=0x{va:x}; PT_LOAD parser did not resolve; see raw section dump above.")
            except Exception as exc:
                report.append(f"  INITTRANSPORT_PATH_STRING ERROR: {type(exc).__name__}: {exc}")
        if kind == "BT_QTI_IMPL":
            # The 64-bit DataHandler::Init symbol is a 4-byte thunk to 0x4bd94.
            # Dump the thunk destination and the baud lookup tables used by ConfigUart.
            for addr, length, label in ((0x4bd94, 0x23c, "DATAHANDLER_INIT_THUNK_DESTINATION_FULL_4BD94_TO_4BFD0"),
                                        (0x318fc, 0x5c, "CONFIGUART_BAUD_TABLE_A"),
                                        (0x31958, 0x5c, "CONFIGUART_BAUD_TABLE_B")):
                for objtool in ("aarch64-linux-gnu-objdump", "objdump"):
                    if not shutil.which(objtool):
                        continue
                    stop = addr + length
                    if label.startswith("CONFIGUART_BAUD_TABLE"):
                        # These addresses are lookup-table data, so use section-aware
                        # raw dumping rather than relying on disassembly of data bytes.
                        dump = subprocess.run([objtool, "-s", f"--start-address=0x{addr:x}",
                                               f"--stop-address=0x{stop:x}", str(path)],
                                              capture_output=True, text=True, errors="replace")
                    else:
                        dump = subprocess.run([objtool, "-drwC", f"--start-address=0x{addr:x}",
                                               f"--stop-address=0x{stop:x}", str(path)],
                                              capture_output=True, text=True, errors="replace")
                    if dump.stdout:
                        report.append(f"  {label}: VA=0x{addr:x}; range=0x{addr:x}-0x{stop:x}; tool={objtool}")
                        # Never truncate the Init thunk: the previous 100-line cap
                        # cut off the final instructions needed to trace Open/UART.
                        report.extend("    " + ln[:500] for ln in dump.stdout.splitlines())
                        break
        for label, token in target_specs[kind]:
            matches = []
            for line in syms.splitlines():
                fields = line.split()
                if len(fields) < 8 or not re.search(r"\bFUNC\b", line):
                    continue
                if fields[6] == "UND" or not re.search(token, fields[-1]):
                    continue
                matches.append((fields[-1], fields[1], fields[2], fields[6]))
            if not matches:
                report.append(f"  {label}: no defined function symbol found")
                continue
            for mangled, address, size, section in matches:
                report.append(f"  FUNCTION: {label}; symbol={mangled}; address=0x{address}; size={size}; section={section}")
                disassembled = False
                # Disassemble the exact virtual-address range. Symbol-name filtering
                # can return only the ELF header on some llvm-objdump builds.
                try:
                    start_addr = int(address, 16)
                    byte_size = int(size, 10)
                    is_32bit = path.read_bytes()[:5] == b"\x7fELF\x01"
                    is_thumb = is_32bit and bool(start_addr & 1)
                    start_addr &= ~1
                    stop_addr = start_addr + byte_size
                except Exception as exc:
                    report.append(f"    ADDRESS RANGE ERROR: {type(exc).__name__}: {exc}")
                    start_addr = stop_addr = 0
                    is_thumb = False
                is_64bit = path.read_bytes()[:5] == b"\x7fELF\x02"
                tools_to_try = (("aarch64-linux-gnu-objdump", "llvm-objdump", "objdump")
                                if is_64bit else
                                ("arm-linux-gnueabi-objdump", "llvm-objdump", "objdump"))
                for tool_name in tools_to_try:
                    if not shutil.which(tool_name) or stop_addr <= start_addr:
                        continue
                    cmd = [tool_name, "-drwC",
                           f"--start-address=0x{start_addr:x}",
                           f"--stop-address=0x{stop_addr:x}"]
                    if is_thumb:
                        # GNU binutils accepts -M force-thumb. LLVM instead needs
                        # an explicit Thumb triple; passing -M makes it fail.
                        if tool_name == "llvm-objdump":
                            cmd += ["--triple=thumbv7a-linux-android"]
                        else:
                            cmd += ["-M", "force-thumb"]
                    cmd.append(str(path))
                    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
                    output = proc.stdout or ""
                    if output and proc.returncode == 0 and re.search(r"^\s*[0-9a-f]+:", output, re.M):
                        report.append(f"    DISASSEMBLER: {tool_name}; exit=0; range=0x{start_addr:x}-0x{stop_addr:x}; thumb={is_thumb}")
                        lines = output.splitlines()
                        report.extend("      " + ln[:500] for ln in lines[-600:])
                        disassembled = True
                        break
                    if proc.stderr:
                        report.append(f"    {tool_name} ERROR: {proc.stderr[:500].replace(chr(10), ' ')}")
                if not disassembled:
                    report.append("    TARGETED DISASSEMBLY: unavailable for exact address range; inspect symbol and relocation records above.")

# DTBO overlays: show complete node ancestry and properties around UART,
# Bluetooth and WCN3990 references. The base-DTB view above is not a substitute
# for checking overlay fragments that may enable or rewire a controller.
report.append("")
report.append("DTBO FULL NODE CONTEXT: WCN3990 / BLUETOOTH / UART / SERIAL")
overlay_dts = sorted(work.glob("dtbo_overlay_*.dts"))
if not overlay_dts:
    report.append("No decompiled DTBO overlay DTS files were produced.")
for dts in overlay_dts:
    lines = dts.read_text(errors="replace").splitlines()
    report.append(f"OVERLAY DTS: {dts.name}; lines={len(lines)}")
    stack = []
    matched_nodes = 0
    for line_no, line in enumerate(lines):
        stripped = line.strip()
        if stripped.endswith("{"):
            stack.append(stripped[:-1].strip())
        if re.search(r"(wcn3990|bluetooth|qup_uart|serial@|uart|hci|bt_wcn)", stripped, re.I):
            matched_nodes += 1
            if matched_nodes <= 100:
                report.append(f"  MATCH line={line_no+1} NODE=/{'/'.join(stack)}")
                lo, hi = max(0, line_no-4), min(len(lines), line_no+18)
                report.extend(f"    DTS[{n+1}]: {lines[n].strip()[:500]}" for n in range(lo, hi))
        if stripped == "};" and stack:
            stack.pop()
    report.append(f"  MATCHED LINES: {matched_nodes}")

# Service and VINTF registrations: determine whether the FM HIDL endpoint and
# Bluetooth HAL are configured as distinct services and how startup is ordered.
report.append("")
report.append("FM / BLUETOOTH SERVICE REGISTRATION AND STARTUP")
service_re = re.compile(r"(android\.hardware\.bluetooth|vendor\.qti\.hardware\.fm|IFmHci|fm_dl|fm_qsoc_patches)", re.I)
for partition, root in fs_roots:
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".rc", ".xml", ".manifest", ".json", ".prop"}:
            continue
        if path.stat().st_size > 4_000_000:
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            continue
        hits = [(i, ln.strip()) for i, ln in enumerate(lines, 1) if service_re.search(ln)]
        if hits:
            report.append(f"  SERVICE CONFIG: {partition}/{path.relative_to(root)}")
            report.extend(f"    L{i}: {ln[:500]}" for i, ln in hits[:100])

# Conclusions are deliberately limited to what static ELF/DT evidence can prove.
report.append("")
report.append("STATIC ANALYSIS LIMITS")
report.append("  A DataHandler symbol/import proves an ELF-level dependency, not that the HCI controller is initialized or that the UART is physically connected.")
report.append("  A UART alias or enabled UART node does not prove WCN3990 binding; look for the actual Bluetooth child node, serdev relationship, or vendor-specific binding.")
report.append("  FM can bypass radio_iris_transport only if the FM HAL's DataHandler implementation reaches an operational Bluetooth HCI transport and the controller accepts the FM vendor command set.")

(report_dir / "RF_CDSP_AUDIT.txt").write_text("\n".join(report) + "\n", encoding="utf-8")
