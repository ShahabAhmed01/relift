#!/usr/bin/env node
// Keep source package versions aligned and require release tags to match them.
// Usage: node scripts/check-release-metadata.mjs [--ref-type tag --tag vX.Y.Z]

import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const errors = [];

function read(path) {
  return readFileSync(resolve(root, path), "utf8");
}

function jsonVersion(path) {
  const value = JSON.parse(read(path)).version;
  if (typeof value !== "string") errors.push(`${path}: missing string version`);
  return value;
}

const cargo = read("Cargo.toml");
const packageSection = cargo.match(/^\[workspace\.package\]\s*([\s\S]*?)(?=^\[|\s*$)/m)?.[1];
const cargoVersion = packageSection?.match(/^version\s*=\s*"([^"]+)"\s*$/m)?.[1];
if (!cargoVersion) errors.push("Cargo.toml: missing [workspace.package].version");

const lock = JSON.parse(read("crates/relift-gui/package-lock.json"));
const versions = [
  ["Cargo.toml [workspace.package]", cargoVersion],
  ["Tauri configuration", jsonVersion("crates/relift-gui/src-tauri/tauri.conf.json")],
  ["GUI package.json", jsonVersion("crates/relift-gui/package.json")],
  ["GUI package-lock.json", lock.version],
  ["GUI package-lock.json root package", lock.packages?.[""]?.version],
];

const citationVersions = [...read("CITATION.cff").matchAll(/^\s*version:\s*["']?([^"'\s#]+)["']?\s*$/gm)]
  .map((match) => match[1]);
if (citationVersions.length === 0) errors.push("CITATION.cff: missing version fields");
for (let index = 0; index < citationVersions.length; index += 1) {
  versions.push([`CITATION.cff version ${index + 1}`, citationVersions[index]]);
}

const expectedVersion = cargoVersion;
for (const [name, version] of versions) {
  if (!version) {
    errors.push(`${name}: version is missing`);
  } else if (expectedVersion && version !== expectedVersion) {
    errors.push(`${name} is ${version}; expected ${expectedVersion}`);
  }
}

const args = process.argv.slice(2);
const options = new Map();
for (let index = 0; index < args.length; index += 2) {
  const key = args[index];
  const value = args[index + 1];
  if (!["--tag", "--ref-type"].includes(key) || !value || options.has(key)) {
    errors.push(`invalid arguments: ${args.join(" ")}`);
    break;
  }
  options.set(key, value);
}

if (options.has("--tag") || options.has("--ref-type")) {
  const tag = options.get("--tag");
  const refType = options.get("--ref-type");
  if (!tag || refType !== "tag") {
    errors.push("release builds must be triggered from a Git tag");
  }
  if (tag && !/^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(tag)) {
    errors.push(`release tag ${tag} is not a supported vMAJOR.MINOR.PATCH tag`);
  }
  if (tag && expectedVersion && tag !== `v${expectedVersion}`) {
    errors.push(`release tag ${tag} does not match source version ${expectedVersion}`);
  }
}

if (errors.length > 0) {
  for (const error of errors) console.error(`Release metadata error: ${error}`);
  process.exitCode = 1;
} else {
  console.log(`Release metadata is consistent at version ${expectedVersion}.`);
}
