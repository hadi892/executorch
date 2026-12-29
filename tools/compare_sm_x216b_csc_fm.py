#!/usr/bin/env python3
import hashlib, os, re, subprocess, sys, tarfile
from pathlib import Path

ROOT = Path("work/csc")
OUT = Path("audit-report")
OUT.mkdir(parents=True, exist_ok=True)
REPORT = OUT / "CSC_FM_DIFF.txt"
PAT = re.compile(rb"fm.?radio|radio.?fm|fm.?tuner|fmradio|fmconfig|fm_qsoc|bt_fm_slim|radio_iris|87[.,]5|108[.,]?000|tuner", re.I)

def sha(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""): h.update(b)
    return h.hexdigest()

def extract_tar(region):
    files=list((ROOT/region).glob("*.tar.md5"))
    if not files: raise RuntimeError(f"No CSC tar.md5 found for {region}")
    tar=files[0]
    dest=ROOT/region/"tar_contents"; dest.mkdir(parents=True,exist_ok=True)
    with tarfile.open(tar,"r:*") as tf:
        tf.extractall(dest, filter="data")
    return tar,dest

def unpack_images(dest):
    for p in list(dest.rglob("*")):
        if not p.is_file(): continue
        if p.name.endswith(".lz4"):
            q=p.with_suffix("")
            subprocess.run(["lz4","-d","-f",str(p),str(q)],check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        elif p.name.endswith(".img"):
            q=p
        else: continue
        if not q.exists(): continue
        kind=subprocess.run(["file","-b",str(q)],capture_output=True,text=True).stdout.strip()
        target=q.parent/(q.name+".extracted")
        if "ext4 filesystem" in kind or "ext2 filesystem" in kind:
            target.mkdir(exist_ok=True)
            subprocess.run(["debugfs","-R",f"rdump / {target}",str(q)],capture_output=True,text=True)
        elif "EROFS" in kind:
            target.mkdir(exist_ok=True)
            subprocess.run(["fsck.erofs",f"--extract={target}",str(q)],capture_output=True,text=True)

def inventory(region, dest):
    rows=[]
    for p in sorted(dest.rglob("*")):
        if p.is_file() and ".extracted" not in p.parts:
            rel=str(p.relative_to(dest))
            rows.append((rel,sha(p),p.stat().st_size))
    return rows

def scan(region, dest):
    hits=[]
    for p in dest.rglob("*"):
        if not p.is_file() or ".extracted" not in p.parts: continue
        try:
            data=p.read_bytes()
        except Exception: continue
        for m in PAT.finditer(data):
            lo=max(0,m.start()-80); hi=min(len(data),m.end()+120)
            hits.append((str(p.relative_to(dest)),data[lo:hi].decode("utf-8","replace").replace("\n"," ")))
            if len(hits)>=4000: return hits
    return hits

with REPORT.open("w") as w:
    w.write("SM-X216B CSC FM CONFIGURATION COMPARISON\n")
    w.write("KSA OJM: X216BXXSCEZEB / X216BOJMCEZEB\n")
    w.write("THL OLM: X216BXXSCEZEA / X216BOLMCEZEA\n")
    w.write("Both are Android 16, bootloader binary C, May 2026 security patch. This is a CSC-only comparison; AP/BL/CP are not compared.\n\n")
    inventories={}
    hits={}
    for region in ("KSA","THL"):
        tar,dest=extract_tar(region)
        w.write(f"\n[{region}] archive={tar.name} size={tar.stat().st_size} sha256={sha(tar)}\n")
        unpack_images(dest)
        inventories[region]=inventory(region,dest)
        hits[region]=scan(region,dest)
        w.write(f"Extracted file inventory ({len(inventories[region])} files):\n")
        for rel,h,size in inventories[region]:
            w.write(f"{h} {size} {rel}\n")
        w.write(f"\nFM-related string hits ({len(hits[region])}):\n")
        for path,s in hits[region]:
            w.write(f"{path}: {s}\n")
    a={x[0]:x[1:] for x in inventories["KSA"]}
    b={x[0]:x[1:] for x in inventories["THL"]}
    w.write("\n\n[PATH DIFFERENCES]\n")
    for p in sorted(set(a)|set(b)):
        if p not in a: w.write(f"THL_ONLY {p} {b[p]}\n")
        elif p not in b: w.write(f"KSA_ONLY {p} {a[p]}\n")
        elif a[p]!=b[p]: w.write(f"DIFFERENT {p} KSA={a[p]} THL={b[p]}\n")
    w.write("\n[INTERPRETATION LIMITS]\n")
    w.write("String hits are leads, not proof that a feature is enabled. No hit does not prove absence if data are compressed, encrypted, compiled, or stored in an unextracted filesystem. CSC cannot create missing kernel drivers, RF hardware, or a tuner path.\n")
print(REPORT.read_text())
