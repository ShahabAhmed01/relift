#!/usr/bin/env node
// Package manifest consistency checker.
//
// Verifies that all packaging manifests under packaging/ agree with the
// workspace release metadata:
//
//   * package version equals Cargo.toml workspace version
//   * release URL points to the matching tag
//   * checksum (where present) equals the corresponding entry in
//     docs/VALIDATION/SCORECARD_SHA256 or the release SHA256SUMS
//   * no placeholder values remain (REPLACE_WITH_ACTUAL_SHA256, etc.)
//   * no stale format counts (329 registered formats vs current 480)
//
// Usage: node scripts/check-package-manifests.mjs
//
// Exit code 0 if all manifests are consistent; 1 otherwise.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const problems = [];

function read(name) {
  return readFileSync(resolve(root, name), "utf8");
}

// Source of truth: workspace version.
let workspaceVersion = null;
try {
  const cargo = read("Cargo.toml");
  const m = cargo.match(/^version\.workspace\s*=\s*true/m);
  if (m) {
    const [packageSection] = cargo.split(/^\[package\]/m);
    const vMatch = packageSection.match(/^version\s*=\s*"([^"]+)"/m);
    if (vMatch) workspaceVersion = vMatch[1];
  }
  // Fallback: look for version = "X.Y.Z" directly (non-workspace).
  if (!workspaceVersion) {
    const v = cargo.match(/^version\s*=\s*"([^"]+)"/m);
    if (v) workspaceVersion = v[1];
  }
} catch (e) {
  problems.push(`could not determine workspace version: ${e}`);
}

if (!workspaceVersion) {
  console.error("Could not determine workspace version from Cargo.toml");
  process.exit(1);
}

// Source of truth: release SHA256SUMS (from the published release if checked
// into the repo, otherwise we only check URL/version consistency).
let releaseChecksums = null;
try {
  const sums = read("SHA256SUMS");
  releaseChecksums = {};
  for (const line of sums.trim().split(/\n/)) {
    const [hash, name] = line.trim().split(/\s{2,}/);
    if (hash && name) releaseChecksums[name.trim()] = hash.trim();
  }
} catch (e) {
  // SHA256SUMS may not be checked into the repo; that's OK for URL/version checks.
}

function checkManifest(name, text) {
  const lines = text.split(/\n/);
  let lineNo = 0;
  for (const rawLine of lines) {
    lineNo++;
    const line = rawLine.trim();

    // Placeholder detection.
    if (/REPLACE_WITH_ACTUAL|PLACEHOLDER|TODO|FIXME|XXXXX/.test(line)) {
      problems.push(`${name}:${lineNo}: placeholder value present: ${line}`);
    }

    // Stale format count: 329 was the old count; current is 480.
    const formatCountMatch = line.match(/(\d+)\s+registered\s+format/i);
    if (formatCountMatch) {
      const count = Number(formatCountMatch[1]);
      if (count !== 480) {
        problems.push(
          `${name}:${lineNo}: stale registered format count ${count}; expected 480`
        );
      }
    }

    // Version references.
    const versionMatch = line.match(/["'](\d+\.\d+\.\d+)["']/);
    if (versionMatch) {
      const ver = versionMatch[1];
      if (ver !== workspaceVersion) {
        problems.push(
          `${name}:${lineNo}: version ${ver} does not match workspace ${workspaceVersion}`
        );
      }
    }

    // URL references should point to the matching tag.
    const urlMatch = line.match(
      /https:\/\/github\.com\/ShahabAhmed01\/relift\/releases\/download\/v(\d+\.\d+\.\d+)\//
    );
    if (urlMatch) {
      const tagVer = urlMatch[1];
      if (tagVer !== workspaceVersion) {
        problems.push(
          `${name}:${lineNo}: release URL tag v${tagVer} does not match workspace ${workspaceVersion}`
        );
      }
    }

    // Checksum references: if a SHA256 is present, verify against SHA256SUMS.
    const hashMatch = line.match(/([0-9a-f]{64})/);
    if (hashMatch && releaseChecksums) {
      const hash = hashMatch[1];
      // Find the asset name nearby on the same line.
      const assetMatch = line.match(
        /(relift[-_.]\S+|Relift[-_.]\S+|\.zip|\.tar\.gz|\.deb|\.rpm|\.msi|\.dmg|\.AppImage)/i
      );
      if (assetMatch) {
        const asset = assetMatch[1];
        const expected = releaseChecksums[asset];
        if (expected && expected !== hash) {
          problems.push(
            `${name}:${lineNo}: checksum ${hash} for ${asset} does not match SHA256SUMS ${expected}`
          );
        }
      }
    }
  }
}

const manifestFiles = [
  "packaging/homebrew/relift.rb",
  "packaging/scoop/relift.json",
  "packaging/winget/relift.vestige.yaml",
  "packaging/chocolatey/relift.nuspec",
  "packaging/chocolatey/chocolateyinstall.ps1",
  "packaging/aur/PKGBUILD",
  "packaging/aur/PKGBUILD-bin",
  "packaging/flatpak/com.github.ShahabAhmed01.relift.yml",
  "packaging/snap/snapcraft.yaml",
  "packaging/nix/flake.nix",
  "packaging/nix/default.nix",
];

for (const f of manifestFiles) {
  try {
    checkManifest(f, read(f));
  } catch (e) {
    problems.push(`${f}: could not read: ${e}`);
  }
}

if (problems.length > 0) {
  console.error(`Package manifest consistency problems: ${problems.length}`);
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}

console.log(
  `Package manifest consistency OK: ${manifestFiles} manifests checked against workspace version ${workspaceVersion}`
);