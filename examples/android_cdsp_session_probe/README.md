# Android CDSP Session Probe (SM6375)

This is an isolated diagnostic scaffold for the Samsung Galaxy Tab A9+ 5G
(SM-X216B, SM6375). It does not modify ExecuTorch runtime code, kernel,
Device Tree, firmware, OnAir, or KISS-DVB.

## Safety boundary

The first stage only:
1. loads `libcdsprpc.so` with `dlopen(RTLD_NOW | RTLD_LOCAL)`;
2. resolves `remote_handle_control`;
3. records loader/symbol errors and the Android process ABI.

**It deliberately does not call `remote_handle_control` yet.** The exact
`DSPRPC_GET_DSP_INFO` request number, structure layout, and capability
attribute values must be matched to the `libcdsprpc.so` shipped in the exact
`X216BXXSCEZEB` firmware. Public FastRPC headers are not ABI proof for this
vendor binary. In particular, older public headers assign request ID 2 to an
unsigned-module operation; guessing request IDs is unsafe.

## What this probe never does

- no `remote_handle64_open()`;
- no `remote_session_control()`;
- no unsigned-module request or setting;
- no skeleton/module load;
- no DSP INVOKE;
- no DMA/rpcmem allocation;
- no ADSP access;
- no RF/IQ capture or synthetic RF data;
- no kernel, DT, firmware, SELinux, or permission changes.

## Result interpretation

- `LIBRARY_LOAD_FAILED`: Android linker/namespace or missing-library issue.
  This is not evidence of SELinux denial by itself.
- `CONTROL_SYMBOL_MISSING`: loaded library does not export the expected API.
- `ABI_GATE_CLOSED`: symbol exists, but session query is intentionally not
  issued until the exact vendor ABI is verified.
- A later `SESSION_QUERY` stage may only be enabled with a reviewed ABI
  adapter derived from the exact firmware library/header pair.

If a future, ABI-verified read-only capability request returns EACCES/EPERM,
stop there and investigate device-node permissions and SELinux policy. Do not
attempt bypasses.

## Build

GitHub Actions cross-compiles the native diagnostic library for Android
arm64-v8a and uploads it as an artifact. This is a native library scaffold,
not an installable APK. An Android app wrapper and on-device execution are
separate subsequent steps.

## Current status

Stage 1 source is implemented. No on-device result is claimed. The exact
firmware's `libcdsprpc.so` has not yet been extracted, so the session-level
request remains disabled by design.
