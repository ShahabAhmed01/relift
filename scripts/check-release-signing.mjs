#!/usr/bin/env node
// Static release supply-chain invariants. Keep this independent of YAML packages
// so it can run in preflight before any build or signing credentials are used.
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptPath = fileURLToPath(import.meta.url);
const defaultRoot = resolve(dirname(scriptPath), "..");

export function loadReleaseSigningInputs(root = defaultRoot) {
  const read = (path) => readFileSync(resolve(root, path), "utf8");
  return {
    workflow: read(".github/workflows/release.yml"),
    prepareWindows: read("scripts/prepare-windows-signing.ps1"),
    signWindows: read("scripts/sign-windows-release.ps1"),
    packageMacos: read("scripts/package-macos-release.sh"),
  };
}

function jobBody(workflow, name) {
  const marker = `\n  ${name}:\n`;
  const start = workflow.indexOf(marker);
  if (start < 0) return "";
  const bodyStart = start + marker.length;
  const remainder = workflow.slice(bodyStart);
  const nextJob = remainder.search(/\n  [a-z][a-z0-9-]*:\n/);
  return remainder.slice(0, nextJob < 0 ? remainder.length : nextJob + 1);
}

export function checkReleaseSigning(inputs) {
  const { workflow, prepareWindows, signWindows, packageMacos } = inputs;
  const errors = [];
  const require = (condition, message) => {
    if (!condition) errors.push(message);
  };
  const requireOrder = (text, labels, context) => {
    let previous = -1;
    for (const label of labels) {
      const index = text.indexOf(label);
      require(index >= 0, `${context}: missing ${label}`);
      if (index >= 0) {
        require(index > previous, `${context}: ${label} is out of order`);
        previous = index;
      }
    }
  };

  const publish = jobBody(workflow, "publish");
  const cli = jobBody(workflow, "cli");
  const gui = jobBody(workflow, "gui");
  const combined = [workflow, prepareWindows, signWindows, packageMacos].join("\n");

  require(publish.length > 0, "release.yml: missing publish job");
  require(/needs:\s*\[cli, gui, sbom\]/.test(publish), "publish must wait for cli, gui, and sbom");
  requireOrder(
    publish,
    [
      "Download final build artifacts",
      "Check final asset set and exclude signing material",
      "Create and verify final SHA-256 manifest",
      "Attest final release assets",
      "Create draft release with final assets",
    ],
    "publish",
  );
  require(publish.includes("sha256sum -c SHA256SUMS"), "publish must verify the final SHA256SUMS manifest");
  require(publish.includes("subject-path: dist/*"), "attestations must cover the final staged assets");
  require(publish.includes("dist/*.pfx") && publish.includes("dist/*.p12"), "publish must reject private-key containers");
  require(publish.includes("dist/*.key") && publish.includes("dist/*.pem"), "publish must reject private-key files");

  const createCount = (workflow.match(/gh release create/g) || []).length;
  require(createCount === 1, "release.yml: expected exactly one gh release create");
  require((publish.match(/gh release create/g) || []).length === 1, "only publish may create the release");
  require(!/gh release (?:upload|download)/.test(workflow), "release assets must not be uploaded or downloaded before final publication");
  require(!workflow.includes("--clobber"), "final assets are immutable; --clobber is forbidden");
  require(!workflow.includes("tauri-apps/tauri-action"), "GUI builds must not auto-publish unsigned assets");
  require(gui.includes("actions/upload-artifact@") && cli.includes("actions/upload-artifact@"), "builders must transfer assets with workflow artifacts");
  require(publish.includes("actions/download-artifact@"), "publish must consume final workflow artifacts");

  require(!/dist[\\/]+[^\s"'*]*\.(?:pfx|p12)/i.test(combined), "certificates must never be written below dist");
  require(
    prepareWindows.includes('Join-Path $env:RUNNER_TEMP "relift-release-signing"'),
    "Windows signing material must be stored in RUNNER_TEMP",
  );
  require(prepareWindows.includes("signCommand"), "Tauri Windows signCommand must sign payloads during bundling");
  require(gui.includes("--config\", $env:RELIFT_WINDOWS_SIGNING_CONFIG"), "Windows GUI build must use the temporary signCommand config");
  require((workflow.match(/Remove Windows signing material/g) || []).length === 2, "both Windows jobs must always clean signing material");

  require(signWindows.includes('Join-Path $env:RUNNER_TEMP "relift-release-signing\\codesign.pfx"'), "Windows signer must read its certificate from RUNNER_TEMP");
  require(signWindows.includes('@(".exe", ".msi")'), "Authenticode signer must allow only PE installers/executables");
  require(signWindows.includes("/fd SHA256") && signWindows.includes("/td SHA256"), "Authenticode signing and timestamps must use SHA-256");
  require(signWindows.includes("verify /pa /v"), "every Authenticode signature must be verified");
  requireOrder(
    cli,
    ["& scripts/sign-windows-release.ps1 -TargetPath $binary", "Compress-Archive", "-TargetPath $packagedBinary -VerifyOnly"],
    "Windows CLI",
  );
  require(gui.includes("-TargetPath $_.FullName -VerifyOnly"), "final Windows GUI installers must be verified after staging");

  requireOrder(
    packageMacos,
    ['sign_target "$binary"', 'tar -czf "$archive"', 'codesign --verify --strict --verbose=2 "$work/archive-check/$(basename "$binary")"'],
    "macOS CLI",
  );
  requireOrder(
    packageMacos,
    ['sign_target "$app"', "hdiutil create", 'tar -czf "$dist/$archive_name"', 'codesign --verify --deep --strict --verbose=2 "$work/archive-check/$(basename "$app")"'],
    "macOS GUI",
  );
  require(packageMacos.includes("notarytool submit") && packageMacos.includes("stapler validate"), "macOS notarization and stapling must be verified");
  require(packageMacos.includes("hdiutil verify") && packageMacos.includes("gzip -t"), "repackaged macOS containers must be verified");

  require(!/\|\|\s*true\b/.test(combined), "signing, packaging, installation, and notarization failures must not be hidden with || true");
  require(!/2>\/dev\/null/.test(combined), "signing and notarization diagnostics must not be discarded");
  require(!/cargo[- ]macho-sign/.test(combined), "archives must not be passed to cargo-macho-sign");
  require(!/(?:signtool|macho-sign|codesign)[^\n]*\.(?:zip|tar\.gz)/i.test(combined), "archive files must not be passed to binary signing tools");

  return errors;
}

function main() {
  const errors = checkReleaseSigning(loadReleaseSigningInputs());
  if (errors.length > 0) {
    console.error("Release signing/publication invariant check failed:");
    for (const error of errors) console.error(`  ${error}`);
    process.exitCode = 1;
    return;
  }
  console.log("Release signing/publication invariant check passed.");
}

if (process.argv[1] && resolve(process.argv[1]) === scriptPath) main();
