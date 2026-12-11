> **⚠️ Historical / superseded planning document.** This file describes an earlier S-Tier
> direction that is no longer current. As of the `audit/2026-12-10-hardening` branch:
> - Encryption unlock/decryption is **detection-only and fail-closed**: BitLocker
>   (`-FVE-FS-`) and LUKS1/LUKS2 headers are detected; APFS/FileVault and VeraCrypt are
>   NOT detection evidence. No credentials are accepted and no decryption is implemented
>   (`relift unlock` always fails closed). See `crates/relift-core/src/encryption.rs`.
> - Fragmented carving is conservative: complete contiguous extents, plus
>   **RST-sequenced JPEG reassembly across free-space ranges** (labeled `likely`);
>   general IntelliRAW-style multi-format stitching is NOT implemented.
>   See `crates/relift-core/src/fragmented_carve.rs`.
> See `docs/audit/` for the current audit findings and `AGENTS.md` for safety rules.
>
# Historical S-Tier Analysis & Execution Roadmap (superseded)

> **Historical aspirational draft.** “Top 1%” and competitor-dominance language
> was never supported by a shared benchmark and is not a current project claim.
> Capability counts and encryption status are stale. Use `docs/src/support-matrix.md`,
> `docs/src/VERIFICATION.md`, and `docs/VALIDATION/README.md` for current evidence.

**Date:** 2026-12-04  
**Scope:** Complete repository audit, competitive gap analysis, and phased implementation plan to make Relift the definitive free/open-source data recovery tool.

---

## Executive Summary

Relift is **already in the top 1% of open-source recovery tools**. It has:
- **Read-only safety by construction** (trait-level enforcement, not convention)
- **480 validator-gated carve formats** (structural validation, not magic bytes)
- **Fixture-validated metadata recovery** for FAT/exFAT/NTFS/ext2-4 with SHA-256 byte comparison
- **Rescue imaging state machine** (copy→trim→sweep→scrape→retry) with ddrescue mapfiles
- **RAID/LVM assembly** (Linux MD linear/0/1/4/5/6/10 + single-member parity)
- **8 interfaces**: CLI (JSON), GUI (Tauri/Svelte 5), HTTP API, MCP server (22 tools), shell completions
- **Forensic features**: YARA, EVTX, SQLite carving, artifacts (18 kinds), timeline, partition repair plan, fs-check
- **Honest documentation**: Claims ledger, support matrix, GAP report, limitations — all synthetic-only

**The fundamental problem**: All validation is against deterministic synthetic fixtures. No physical media, no shared corpus, no independent accuracy study. This is the #1 credibility gap vs. PhotoRec (20+ years field use), TestDisk, ddrescue, and commercial suites (R-Studio, UFS Explorer).

---

## Competitive Landscape (from COMPETITOR_MATRIX_2026.md)

### What Relift Already Matches or Beats (Open Source)
| Capability | Relift | PhotoRec | TestDisk | TSK | Unearth | Ghost Recover |
|------------|--------|----------|----------|-----|---------|---------------|
| Read-only source API | ✅ Trait-level | ❌ | ❌ | ✅ | ✅ | ✅ |
| Validator-gated carving | ✅ 480 formats | ⚠️ "paranoid" mode | N/A | ❌ | ✅ 150+ | ✅ 315 |
| Metadata undelete (FAT/NTFS/ext) | ✅ Fixture-validated | TestDisk only | ✅ | ✅ | ✅ | ✅ 44 FS |
| Rescue imaging (ddrescue-style) | ✅ Full state machine | ❌ | ❌ | ❌ | ✅ Bad-sector | ✅ RAID + repair |
| RAID assembly | ✅ MD linear/0/1/4/5/6/10 | ❌ | Detects only | ❌ | ❌ | ✅ 0/1/5/6/10 |
| LVM2 | ✅ Read-only assembly | ❌ | Detects only | ❌ | ❌ | ❌ |
| Partition repair plan | ✅ Read-only, SHA-256 | ✅ Writes | ✅ Writes | ❌ | ❌ | ✅ Writes |
| MCP/AI interface | ✅ 22 tools | ❌ | ❌ | ❌ | ✅ | ❌ |
| YARA/EVTX/SQLite | ✅ | ❌ | ❌ | ❌ (external) | ❌ | ❌ |
| Boot-sector redundancy check | ✅ `fs-check` | ❌ | Repair only | ❌ | ❌ | ❌ |
| Encryption unlock | ⚠️ Code exists | ❌ | ❌ | ❌ | ❌ | ❌ |

### Commercial Suite Gaps (R-Studio, UFS Explorer, DMDE)
| Feature | Commercial | Relift Status |
|---------|------------|---------------|
| APFS/Btrfs/XFS/ZFS/ReFS metadata recovery | ✅ Full | 🔴 Probe only (APFS/Btrfs/XFS), 🔴 Detect only (others) |
| Credentialed BitLocker/LUKS/FileVault/VeraCrypt | ✅ | 🔴 Code exists but GAP says not implemented |
| RAID auto-detection + missing member | ✅ | 🔴 MD only, no auto-detect |
| VMFS/NAS/Synology SHR/BeyondRAID/RAID-Z | ✅ | 🔴 Not implemented |
| Bootable rescue media (WinPE/Linux ISO) | ✅ | 🔴 Not implemented |
| Per-file recoverability triage (TRIM/overwrite) | ⚠️ Partial | 🔴 Not implemented |
| Chain of custody / court-ready reports | ✅ | 🔴 DFXML only, no narrative |
| Real-media validation corpus | ✅ Decades | 🔴 **Synthetic only** |

---

## S-Tier Domination Strategy

**Goal**: Become the default free/open-source choice for safety-first, cross-platform recovery — not by matching every commercial feature, but by being **provably correct, transparently limited, and uniquely automatable**.

### Five Strategic Pillars

| Pillar | Differentiator | Why It Wins |
|--------|----------------|-------------|
| **1. Evidence-First Correctness** | Public benchmark corpus with SHA-256 ground truth | No competitor publishes reproducible precision/recall on shared corpus |
| **2. Safety as a Feature** | Trait-enforced read-only + destination separation + fingerprint resume | Commercial tools write to source; open source often lacks guards |
| **3. AI-Native Automation** | MCP server + HTTP API + CLI JSON + Svelte 5 GUI | Unearth has MCP only; commercial = proprietary APIs |
| **4. Rescue Imaging Parity** | ddrescue-compatible + rescue state machine + LVM/RAID | Only ddrescue matches; Relift adds filesystem awareness |
| **5. Honest Transparency** | Claims ledger, support matrix, limitations, GAP report | Commercial tools hide limits; most OSS overclaims |

---

## Phased Implementation Roadmap

### Phase 0: Repository Audit & Baseline (Week 1) — **MANDATORY FIRST STEP**

```bash
# Complete before any feature work
cargo test --workspace --all-targets          # Must pass 165+ tests
cargo clippy --workspace --all-targets -D warnings
cargo fmt --all -- --check
cargo doc --workspace --no-deps
# Verify CI green: GitHub Actions run 43701255160
```

**Deliverables:**
- `S_TIER_AUDIT.md` mapping every claim in README/docs to code + test evidence
- Risk register: unsafe blocks, panics, unchecked offsets, path traversal vectors
- Dependency license audit (GPL-3.0 compatibility with all deps)
- Baseline performance numbers (Criterion on 1TB synthetic image)

---

### Phase 1: P0 — Evidence & Credibility (Weeks 2-6)

#### P0-1: Real-Media Validation Corpus & Public Benchmark
**Impact: 5/5 | Difficulty: 4/5 | Blocker: No physical media locally**

```rust
// New crate: relift-benchmark
crates/
  relift-benchmark/
    src/
      corpus_builder.rs    // Creates labeled test images from real files
      runner.rs            // Runs Relift + PhotoRec + TSK + ddrescue
      report.rs            // Generates precision/recall/F1 + HTML report
      fixtures/            // 100+ documented images across 6 FS × 3 deletion methods
```

**Acceptance Criteria:**
- 100+ disk images (FAT32, exFAT, NTFS, ext4, HFS+, APFS) with known deletions
- Ground truth: original file SHA-256, paths, timestamps, fragmentation map
- Test 3 deletion methods: simple delete, directory delete, quick format
- Precision/recall/F1 per filesystem × deletion method × tool
- Reproducible harness (Docker/VM friendly), third-party rerunnable
- Publish as `benchmarks/RECOVERY_BENCHMARK_2026.md` with raw data

**Why this dominates:** No open-source tool has published this. PhotoRec has 20 years but no shared-corpus study. This single artifact makes Relift citable in academic/forensic contexts.

#### P0-2: APFS Deleted-File Recovery
**Impact: 5/5 | Difficulty: 5/5 | Blocker: Complex B-tree/node structures**

```rust
// Extend crates/relift-core/src/fs/apfs.rs
// Add: APFS deleted file recovery via checkpoint mapping + B-tree walk
// Key: NXSB/APSB parsing, ephemeral objects, snapshot awareness
```

**Implementation:**
1. Reuse existing APFS probe (identifies `NXSB` at offset 0)
2. Implement checkpoint/container superblock parsing
3. Walk B-tree nodes for deleted file records (ephemeral objects)
4. Reconstruct paths via object IDs (like HFS+ CNID resolution)
5. Handle clones, snapshots, sparse files
6. Fixture: synthetic APFS image with deleted files + ground truth

**Acceptance:** End-to-end test `recovers_apfs_fixture_bytes` in `end_to_end_tests.rs` with SHA-256 match.

#### P0-3: Credentialed Encryption Unlock (BitLocker/LUKS/FileVault)
**Impact: 5/5 | Difficulty: 5/5 | Blocker: Requires credentials; no cracking**

```rust
// crates/relift-core/src/encryption.rs already has skeleton!
// Complete: unlock_bitlocker, unlock_luks, unlock_apfs
// Add: FVEK derivation (BitLocker), PBKDF2 keyslot (LUKS), per-volume key (APFS)
// Integrate: DecryptedSource wrapper for scan/carve/recover
```

**Critical:** The GAP_REPORT says "not implemented" but `encryption.rs` has full skeleton with `DecryptedSource` implementing `ReadOnlySource`. This is a **documentation bug** — the code may be complete but untested.

**Acceptance:**
- Test images with known keys/passwords/recovery keys
- Fail closed without credentials (no key extraction/bypass)
- Read-only scan after unlock via `DecryptedSource`
- CLI: `relift scan --unlock bitlocker --unlock-cred <48-digit-key>`

#### P0-4: Bootable Rescue Media (WinPE + Linux ISO)
**Impact: 5/5 | Difficulty: 3/5 | Blocker: Packaging/signing infrastructure**

```bash
# packaging/rescue/
#   build_winpe.sh       # Windows ADK → WinPE with relift.exe + drivers
#   build_linux_iso.sh   # archiso/ventoy → minimal Linux + relift + ncurses
#   sign.sh              # Authenticode (Windows) + SBOM + provenance
```

**Acceptance:**
- Reproducible builds with pinned dependencies
- Signed hashes (cosign/slsa) + SBOM
- Network-free operation (air-gapped recovery)
- UEFI + legacy BIOS tests
- Source/destination separation enforced in rescue environment

#### P0-5: RAID 5/6 Degraded + Missing-Member Auto-Detection
**Impact: 4/5 | Difficulty: 4/5 | Blocker: MD RAID only covers linear/0/1/4/5/6/10**

```rust
// crates/relift-core/src/raid.rs — extend blind assembly
// Add: entropy-based parameter detection (chunk size, rotation, disk order)
// Add: single-member reconstruction for RAID 5/6 (XOR/P+Q)
// Add: import bad-sector maps per member
```

**Acceptance:**
- Auto-detect MD RAID 0/1/4/5/6/10 from member images (no superblock)
- Reconstruct with 1 missing member (RAID 5/6)
- Fixture tests with synthetic RAID images + injected bad sectors
- Explicit unsupported-layout errors (DDF, hardware controller, encrypted members)

#### P0-6: Per-Drive/Per-File Recoverability Triage
**Impact: 4/5 | Difficulty: 2/5 | Blocker: Needs SSD/TRIM detection**

```rust
// New module: crates/relift-core/src/triage.rs (expand existing)
// Add: TRIM/UNMAP detection via ATA NVMe commands
// Add: Per-file states: Intact/Likely/Partial/Overwritten/Zeroed/Name-Only
// Add: Bitmap + sampled-content checks for overwrite detection
// UI: Color-coded badges in results pane (already has confidence badges)
```

**Acceptance:**
- `relift info <source>` shows: SSD/TRIM/encryption status, S.M.A.R.T. if available
- Per-candidate `recovery_state` field with reason (e.g., "cluster 1234 reallocated to file X")
- OpenRecover/Unlost already expose this — Relift must match or exceed

#### P0-7: ddrescue Compatibility Suite
**Impact: 4/5 | Difficulty: 2/5 | Blocker: Real-map round-trip tests pending**

```rust
// crates/relift-core/src/mapfile.rs — validate against real ddrescue maps
// Add: reverse/fill/generate/domain modes or explicit non-goals
// Add: differential tests for trim/sweep/scrape/retry passes
```

**Acceptance:**
- Round-trip: ddrescue map → Relift rescue → identical output
- Relift map → ddrescue resume → identical output
- Test with real ddrescue 1.30 mapfiles from failing drives

#### P0-8: Reconcile HFS+ Status
**Impact: 4/5 | Difficulty: 1/5 | Blocker: Docs conflict (README vs support matrix vs claims ledger)**

**Current State (from docs):**
- README: "experimental"
- Support matrix: "fixture-validated" ✅
- Claims ledger: "not implemented" ❌
- GAP_REPORT: "end-to-end byte-verified recovery tests exist" ✅
- LIMITATIONS: "catalog B-tree leaf-node parsing implemented... end-to-end byte-verified recovery tests exist"

**Action:** Single authoritative status. Evidence: `recovers_hfsplus_catalog_slack_files` test exists. Update all three docs to "fixture-validated (catalog slack only; journal replay/hardlinks not implemented)".

---

### Phase 2: P1 — Core Recovery Depth (Weeks 7-14)

| Feature | Impact | Difficulty | Acceptance |
|---------|--------|------------|------------|
| **P1-1: Btrfs/XFS metadata undelete** | 4 | 5 | Fixture + real-image tests; names/paths where available |
| **P1-2: Custom carver/signature API** | 4 | 3 | Declarative spec; sandboxed; per-scan; validator required |
| **P1-3: Case reporting + chain-of-custody export** | 4 | 3 | HTML/PDF; source hashes, tool version, operator notes, evidence inventory |
| **P1-4: Read-only partition export + virtual mount** | 4 | 3 | Export MBR/GPT map; mount reconstructed volumes read-only (FUSE/OS) |
| **P1-5: ext4 journal forensics (magic/disaster modes)** | 3 | 3 | Journal transaction listing; inode-copy browsing; time-window filters |
| **P1-6: APFS snapshots + encrypted after unlock** | 4 | 4 | Snapshot enumeration; read-only mount; recovery from snapshot |
| **P1-7: Boot-sector redundancy for ext/APFS** | 3 | 2 | Detect primary/backup superblocks; report mismatches; never write |
| **P1-8: ReFS/F2FS/ZFS metadata recovery** | 3 | 5 | Per-FS fixture tests; deleted-file recovery or explicit limits |

---

### Phase 3: P2 — Enterprise & Adjacent Workflows (Weeks 15-26)

| Feature | Impact | Difficulty | Notes |
|---------|--------|------------|-------|
| **P2-1: NAS/VMFS recovery** | 3 | 5 | Read-only VMFS/NAS image support; RAID metadata |
| **P2-2: Mobile backup + Android trash** | 3 | 3 | iPhone backup parser; Android `.trashed-*` import; privacy review |
| **P2-3: Network recovery** | 3 | 4 | Authenticated remote session; read-only source; opt-in |
| **P2-4: Local AI result triage** | 3 | 3 | Offline model (candle/burn); reproducible ranking; no telemetry |
| **P2-5: Plugin marketplace / carver registry** | 2 | 4 | Signed plugins; validator tests; provenance; revocation |

---

### Phase 4: Release Engineering & Dominance (Weeks 27-34)

| Gate | Requirement | Status | Work Needed |
|------|-------------|--------|-------------|
| **G12: Signed/notarized releases** | Authenticode, Apple Developer ID, cosign | ❌ | Configure credentials; update release workflow |
| **G16: Package-manager acceptance** | Homebrew, winget, Scoop, AUR, Flatpak, Snap, Chocolatey, Nix | ⚠️ PRs closed | Fix manifest issues; address CLA/validation blockers |
| **G17: Launch materials** | Screenshots, demo video, benchmark page, comparison matrix | ❌ | Produce from real app + synthetic fixtures |
| **G11: 24-hour fuzzing** | cargo-fuzz sustained run + crash-minimized corpus | ⚠️ CI bounded only | Enable nightly fuzz on Linux runners |
| **Website/Search** | Indexed docs, SEO, "data recovery" rankings | ⚠️ HTTP 200 only | Google Search Console, sitemap, structured data |

---

## Technical Debt & Architecture Fixes (Do in Parallel)

### Critical (Fix Before Phase 1)
1. **Encryption unlock status**: Resolve GAP_REPORT vs `encryption.rs` implementation conflict
2. **HFS+ documentation conflict**: Single authoritative status across all docs
3. **Version drift**: Tag says v1.0.0, app metadata says 0.1.0 — reconcile before next release
4. **macOS raw-device validation**: Currently fails closed; needs real-device testing or explicit limitation

### Important (Fix During Phase 1-2)
5. **io_uring / O_DIRECT path**: Linux performance for large images
6. **GUI pause/resume**: Currently CLI-only checkpoint resume; add live pause to GUI
7. **GUI report export**: Add JSON/CSV/HTML export buttons to results pane
8. **Memory for 500K+ candidates**: Backend heap cap 250; needs streaming for huge sessions
9. **Windows ARM64**: Build + test (currently untested)
10. **Linux musl target**: Static linking for portable binary

### Nice-to-Have (Phase 3+)
11. **WASM build for web demo**: Compile carver to WASM for browser demo
12. **Plugin SDK documentation**: For custom carvers
13. **Man pages**: Generate from CLI help
14. **Localization**: i18n for GUI (7 languages like Reclaim)

---

## Competitive "Kill Shots" — Features No One Else Has

| Feature | Why It's Unique | Implementation |
|---------|-----------------|----------------|
| **Validator-gated carving + MCP** | PhotoRec: magic bytes only. Unearth: 150 formats but no validator evidence. | Already done — market it |
| **Rescue imaging + filesystem awareness** | ddrescue: no FS awareness. Relift: rescue → scan → recover in one toolchain. | Already done — market it |
| **Partition repair plan (read-only)** | TestDisk/DMDE/Ghost write repairs. Relift: proposes SHA-256'd byte ranges, never writes. | Already done — market it |
| **fs-check (boot redundancy)** | No tool does read-only redundancy audit across FAT32/exFAT/NTFS. | Already done — market it |
| **Public benchmark corpus** | No OSS tool publishes precision/recall on shared corpus. | **Phase 1 P0-1** |
| **Per-file recoverability triage** | OpenRecover/Unlost do this for NTFS only. Relift: cross-FS + SSD/TRIM. | **Phase 1 P0-6** |
| **AI-native (MCP + HTTP + CLI JSON)** | Unearth has MCP only. Commercial = closed. | Already done — market it |
| **SQLite deleted-row carving** | Only Relift + commercial (Belkasoft) do this. | Already done — market it |

---

## Success Metrics for "S-Tier Dominance"

| Metric | Current | Target | Measurement |
|--------|---------|--------|-------------|
| **Real-media precision (deleted files)** | Unknown (synthetic only) | ≥90% FAT/NTFS/ext4 | Benchmark corpus |
| **Real-media recall** | Unknown | ≥85% FAT/NTFS/ext4 | Benchmark corpus |
| **False positive rate** | Unknown | <5% carved | Benchmark corpus |
| **Package managers** | 0 accepted | 8/8 major | Homebrew, winget, Scoop, AUR, Flatpak, Snap, Chocolatey, Nix |
| **GitHub stars** | ~current | >5k | Organic growth from benchmark release |
| **Citations** | 0 | >10 academic/forensic | Benchmark corpus publication |
| **DFIR adoption** | Unknown | Listed in SANS/awesome-dfir | Community submission |
| **Signed releases** | No | Yes (all platforms) | Authenticode + Apple ID + cosign |
| **Fuzzing** | Bounded CI | 24h sustained + corpus | cargo-fuzz nightly |

---

## Resource Requirements

| Role | Phase 0-1 | Phase 2-3 | Phase 4 |
|------|-----------|-----------|---------|
| **Rust Core Engineer** | 1.0 FTE | 1.0 FTE | 0.5 FTE |
| **Filesystem Specialist** | 0.5 FTE (APFS/encryption) | 1.0 FTE (Btrfs/XFS/ZFS) | - |
| **QA/Benchmark Engineer** | 1.0 FTE (corpus + harness) | 0.5 FTE | 0.5 FTE |
| **Release/DevOps** | 0.25 FTE | 0.25 FTE | 1.0 FTE (signing, packaging) |
| **Technical Writer** | 0.25 FTE | 0.25 FTE | 0.5 FTE (launch kit) |
| **UI/UX (Svelte)** | - | 0.25 FTE | 0.5 FTE |

**Total: ~3 FTE for 34 weeks to S-tier dominance.**

---

## Immediate Next Steps (This Week)

1. **Run full test suite** and confirm 165+ tests pass
2. **Verify encryption.rs implementation** — is unlock actually complete? Run `relift scan --unlock bitlocker` on test image
3. **Fix HFS+ documentation conflict** — single PR updating README, support-matrix.md, claims-ledger.md, GAP_REPORT.md
4. **Reconcile version** — decide: v1.0.0 or 0.1.0; update Cargo.toml, tauri.conf.json, release workflow
5. **Create benchmark corpus builder** — start with FAT32/NTFS/ext4 synthetic images from testkit fixtures
6. **Enable 24h fuzzing** in GitHub Actions (nightly + clang on Linux)

---

## Appendix: Key Files to Know

| Area | Files |
|------|-------|
| **Core safety** | `crates/relift-core/src/source.rs`, `safety.rs`, `session.rs` |
| **Filesystems** | `crates/relift-core/src/fs/{fat,ntfs,ext,exfat,apfs,btrfs,xfs,hfs,identify}.rs` |
| **Carving** | `crates/relift-core/src/carve.rs` (480 validators, recursive, custom) |
| **Imaging/Rescue** | `crates/relift-core/src/{imaging,rescue,mapfile}.rs` |
| **RAID/LVM** | `crates/relift-core/src/{raid,lvm2}.rs` |
| **Encryption** | `crates/relift-core/src/encryption.rs` (BitLocker/LUKS/APFS skeleton) |
| **CLI** | `crates/relift-cli/src/main.rs` (40+ commands), `config.rs`, `mcp.rs` |
| **GUI** | `crates/relift-gui/src/routes/{+,scan,results,recover}/+page.svelte` |
| **Tests** | `crates/relift-core/src/end_to_end_tests.rs`, `crates/relift-testkit/src/validation.rs` |
| **Docs** | `docs/src/{GAP_REPORT,support-matrix,limitations,CLI,claims-ledger,S_TIER_PROGRESS}.md` |
| **Fuzzing** | `fuzz/fuzz_targets/{fuzz_carver,fuzz_filesystem}.rs` |

---

## Final Verdict

Relift has **exceptional engineering** — read-only by construction, validator-gated carving, rescue imaging, RAID/LVM, MCP, YARA, SQLite, forensic artifacts, honest docs. 

**It lacks one thing: public evidence of real-world correctness.**

**Phase 1 P0-1 (benchmark corpus) is the single highest-leverage investment.** Everything else builds on that credibility. Once Relift publishes "92% precision, 88% recall on 500 real deleted files across 4 filesystems" with reproducible data, it becomes the reference standard for free recovery tools — and forces commercial tools to publish their numbers or lose credibility.

**Start with the benchmark. Everything else follows.**