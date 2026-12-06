# CustomMyKeymint Agent Guide

## Project Boundaries

- Before adding a method, helper, abstraction, configuration field, or utility, inspect the
  directly relevant modules for equivalent behavior. Reuse or minimally extend existing code.
- Android is the only production and acceptance target. Target-specific build, check, and test
  commands must use `aarch64-linux-android`; host or x86_64 success alone is insufficient.
- Compatibility scope: Android 12-17; Linux kernels 4.14-6.18 and newer LTS kernels. Preserve
  behavior across this range, and do not claim a platform was validated without evidence.
- Do not introduce new non-Rust product or runtime code without explicit approval. Existing Python
  build/deployment scripts and shell packaging assets are tooling, not precedent for new runtime
  components.

## AI Contribution Enforcement

- If an AI agent runs `git commit`, including on a user's behalf, it must identify its model name
  and version in the commit message using `Assisted-by: <model name and version>`.

## Review Scope

- Do not report or fix scenarios that require multiple independently abnormal, low-probability
  conditions and are unreachable through normal supported operation.
- When excluding such a scenario, state the concrete conditions that must coincide and why normal
  supported paths cannot reach it. Low frequency or a narrow timing window alone does not exclude
  an issue reachable through normal supported operation.

## Behavioral Invariants

### OMK Routing

- Route using the current caller, filter, method, configuration, and security-level carrier. For a
  caller allowed by `scoop`, an enabled intercept routes to OMK; a disabled intercept leaves
  System unchanged.
- `get_key_entry`, `update_subcomponent`, `delete_key`, `grant`, and `ungrant` addressed by
  an `APP` or `SELINUX` alias keep the original System call when OMK returns the
  service-specific `KEY_NOT_FOUND`. System applies its normal permission checks. Do not copy keys,
  translate descriptors, or apply this rule to `KEY_ID`, `GRANT`, or other error codes.
- Resolve a `GRANT` descriptor through OMK's grant table (`IOhMyKsService::isOmkGrant`). A
  grant OMK never accepted stays on System; errors after the request reaches the owning backend
  remain authoritative.
- Return other OMK business errors as-is. Apart from the alias case, only confirmed
  OMK-unavailable failures may preserve the original System reply. Normalize other transport,
  boundary, and injector failures to the existing AOSP-compatible error path. Reuse the existing
  classifiers.

### Persistent and Temporary Files

- Obtain the user's explicit approval before creating any file that requires permanent storage.
- Delete every temporary probe artifact immediately after the probe completes.
- All persistent data should be in `/data/misc/keystore/omk/data/`

### Telephony Attestation IDs

- `AttestationIdInfo` is field-wise. A device may legitimately have one IMEI, no IMEI2, no MEID,
  or no telephony identifiers. Empty optional telephony fields, including explicit empty overrides,
  do not invalidate brand, device, product, serial, manufacturer, model, or an available IMEI.
- Runtime discovery is best-effort and one-shot per KeyMint process once the required Binder
  services are registered; TEE and StrongBox share the resolved snapshot. After all applicable
  direct Binder APIs and property fallbacks have been attempted once, cache and return
  `Some(AttestationIdInfo)` even when telephony fields are partial or all empty.
- If an actually attempted `phone`, `iphonesubinfo`, or `package_native` Binder service is not yet
  registered, return `Ok(None)` without updating runtime, persisted, process, or TA caches so a
  later request can retry. Empty values, unsupported APIs, permission failures, and other probe
  errors from registered services still complete the one-shot snapshot.
- `Ok(None)` means the entire ID snapshot is not ready and remains retryable. Do not use it merely
  because IMEI2, MEID, or all telephony fields are absent after one-shot discovery.
- Preserve every valid candidate returned by any slot or API. A failure or unsupported result from
  another probe must not discard successful values or turn the resolved snapshot into an error.
  Individual probe failures are internal discovery failures, not scoop-routed OMK business errors.
- Return `CANNOT_ATTEST_IDS` only when an explicitly requested ID is absent or mismatched. Missing
  unrequested IMEI2 or MEID must not block ordinary attestation or requests for other IDs.
- Use the existing privileged fork helper and direct Binder calls. Do not add shell commands or
  `service call` parsing. Compare platform behavior against `android17-release`, not AOSP `main`;
  Android 12-17 validate only the device-ID tags actually requested.
- Changes to this path must preserve single-IMEI devices, devices with IMEI but no MEID, devices
  with no telephony identifiers, partial probe success, and the existing process/TA cache
  boundaries.

### Auth-Bound APP Key Storage

- The injector must not patch auth-bound APP `generateKey` request flags.
- The key-storage path must pass the original flags unchanged to
  `SUPER_KEY.handle_super_encryption_on_key_init`. Do not add CE-availability probes or retry with
  `KEY_FLAG_AUTH_BOUND_WITHOUT_CRYPTOGRAPHIC_LSKF_BINDING` ORed into the flags.
- `Enforcements::super_encryption_required` is the only place where that flag disables
  cryptographic LSKF binding.
- If `SuperEncryptionType::CredentialEncrypted` has no unlocked CredentialEncrypted super key,
  preserve `LOCKED` or `UNINITIALIZED`. Do not turn that state into successful storage based on
  `sys.user.<id>.ce_available` or similar Android CE-availability signals.

## Repository Conventions

- Use targeted `rg` searches. Keep edits ASCII unless the file already uses non-ASCII.
- Treat `refs/` as non-build reference, probe, and evidence material. It is not part of the main
  Cargo workspace or shipped module. Use it for contract checks, but verify conclusions against the
  compiled Rust path and the relevant Android release. Edit it only when the task includes reference
  documentation, probes, or reports.
- For injector or detector investigations, start from injector-visible routing, state, and fresh
  scooped/plain runtime evidence. Use `refs/keymint` and `refs/keystore2` as final contract checks,
  not as a reason for speculative production rewrites.
- For every substantial change, check whether any documentation under `docs/` describes the
  affected behavior and update it when needed.
- Documentation under `docs/` must describe only the latest behavior. Never mix in previous
  behavior, migration history, fixed-issue narratives, or comparisons with older releases.
- When `config.rs` changes the `injector.toml` or `config.toml` schema, defaults, accepted values, or
  runtime semantics, keep `template` in sync.

## Validation and Deployment

- For Rust code changes, run the repository's Android gate before handoff:

  ```sh
  cargo fmt --all -- --check
  cargo clippy --target aarch64-linux-android --workspace --all-targets -- -D warnings
  cargo test --target aarch64-linux-android --workspace --no-run
  ```

- Always follow [Rust Style Guide](https://doc.rust-lang.org/style-guide/index.html)
  and [Google Style Guides](https://google.github.io/styleguide/rustguide.html). Prefer Google's
  style if there's any conflicts.

- When an authorized aarch64 Android device is available, execute every generated workspace test
  binary on-device. If the device is unavailable, report that the device gate was not run; do not
  present host-side compilation as full validation. Documentation-only changes do not require code
  tests.
- For binary hot updates, prefer:

  ```sh
  python scripts/deploy_hot_update.py --serial <serial> --abi arm64-v8a --restart all
  ```

  It builds, deploys, verifies hashes, and restarts KeyMint and the injector without rebooting.
  Verify the affected runtime path after deployment; a healthy KeyMint listener alone does not
  prove that keystore2 has refreshed a stale injector RPC session.
- Do not add `#[allow(...)]` solely to silence Clippy. Any necessary exception must have a concrete,
  documented reason and direct approval from user.
