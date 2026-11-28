import assert from "node:assert/strict";
import test from "node:test";
import { checkReleaseTarget } from "./check-release-target.mjs";

function response(status, body = {}) {
  return {
    status,
    ok: status >= 200 && status < 300,
    async json() {
      return body;
    },
  };
}

test("allows a tag with no existing release", async () => {
  const result = await checkReleaseTarget("owner/repo", "v1.0.1", "token", async () => response(404));
  assert.equal(result, "No release exists for v1.0.1.");
});

test("allows resuming a draft release", async () => {
  const result = await checkReleaseTarget("owner/repo", "v1.0.1", "token", async () => response(200, { draft: true }));
  assert.equal(result, "Draft release v1.0.1 exists; rerun may update that draft.");
});

test("refuses to overwrite a published release", async () => {
  await assert.rejects(
    checkReleaseTarget("owner/repo", "v1.0.0", "token", async () => response(200, { draft: false })),
    /Refusing to overwrite published release v1\.0\.0/,
  );
});

test("fails closed when the release lookup returns an API error", async () => {
  await assert.rejects(
    checkReleaseTarget("owner/repo", "v1.0.1", "token", async () => response(403)),
    /HTTP 403/,
  );
});

test("fails closed when the API response is malformed", async () => {
  await assert.rejects(
    checkReleaseTarget("owner/repo", "v1.0.1", "token", async () => response(200, {})),
    /no draft status/,
  );
});

test("encodes tags and sends the scoped API headers", async () => {
  let requestUrl;
  let requestOptions;
  await checkReleaseTarget("owner/repo", "v1.0.1-rc/2", "secret", async (url, options) => {
    requestUrl = url;
    requestOptions = options;
    return response(404);
  });
  assert.equal(requestUrl, "https://api.github.com/repos/owner/repo/releases/tags/v1.0.1-rc%2F2");
  assert.equal(requestOptions.headers.Authorization, "Bearer secret");
  assert.equal(requestOptions.headers["X-GitHub-Api-Version"], "2022-11-28");
});
