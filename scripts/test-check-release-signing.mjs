import assert from "node:assert/strict";
import test from "node:test";
import { checkReleaseSigning, loadReleaseSigningInputs } from "./check-release-signing.mjs";

const valid = loadReleaseSigningInputs();
const copy = () => ({ ...valid });

function expectViolation(inputs, pattern) {
  const errors = checkReleaseSigning(inputs);
  assert.ok(errors.some((error) => pattern.test(error)), `Expected ${pattern}; got:\n${errors.join("\n")}`);
}

test("current release workflow preserves signing and publication invariants", () => {
  assert.deepEqual(checkReleaseSigning(copy()), []);
});

test("rejects private-key containers in artifact directories", () => {
  const inputs = copy();
  inputs.workflow += '\n# unsafe example: dist/codesign.pfx\n';
  expectViolation(inputs, /certificates must never be written below dist/);
});

test("requires runtime private-material exclusion before publication", () => {
  const inputs = copy();
  inputs.workflow = inputs.workflow.replace("dist/*.pfx dist/*.p12", "dist/*.p12");
  expectViolation(inputs, /reject private-key containers/);
});

test("rejects re-uploading or replacing release assets", () => {
  const inputs = copy();
  inputs.workflow = inputs.workflow.replace("gh release create", "gh release upload");
  expectViolation(inputs, /must not be uploaded|expected exactly one/);
});

test("rejects publication before final attestation", () => {
  const inputs = copy();
  inputs.workflow = inputs.workflow
    .replace("Attest final release assets", "ORDER_SENTINEL")
    .replace("Create draft release with final assets", "Attest final release assets")
    .replace("ORDER_SENTINEL", "Create draft release with final assets");
  expectViolation(inputs, /out of order/);
});

test("rejects signing the CLI archive instead of its enclosed executable", () => {
  const inputs = copy();
  inputs.signWindows = inputs.signWindows.replace('@(".exe", ".msi")', '@(".exe", ".msi", ".zip")');
  expectViolation(inputs, /only PE installers\/executables/);
});

test("rejects hidden macOS signing or notarization failures", () => {
  const inputs = copy();
  inputs.packageMacos += '\nxcrun notarytool submit damaged.zip --wait || true\n';
  expectViolation(inputs, /must not be hidden/);
});

test("rejects removing pre-archive Mach-O signing", () => {
  const inputs = copy();
  inputs.packageMacos = inputs.packageMacos.replace('sign_target "$binary"', '# signing removed');
  expectViolation(inputs, /macOS CLI: missing sign_target/);
});
