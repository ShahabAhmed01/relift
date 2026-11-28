#!/usr/bin/env node
// Refuse release workflow runs that would replace a published GitHub release.

import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

export async function checkReleaseTarget(repository, tag, token, request = fetch) {
  const encodedRepository = repository.split("/").map(encodeURIComponent).join("/");
  const encodedTag = encodeURIComponent(tag);
  const url = `https://api.github.com/repos/${encodedRepository}/releases/tags/${encodedTag}`;
  let response;
  try {
    response = await request(url, {
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "X-GitHub-Api-Version": "2022-11-28",
      },
      signal: AbortSignal.timeout(15000),
    });
  } catch (error) {
    throw new Error(`GitHub release lookup failed: ${error}`, { cause: error });
  }

  if (response.status === 404) return `No release exists for ${tag}.`;
  if (!response.ok) {
    throw new Error(`GitHub release lookup failed with HTTP ${response.status}`);
  }

  const release = await response.json();
  if (typeof release?.draft !== "boolean") {
    throw new Error("GitHub release lookup returned no draft status");
  }
  if (release.draft) return `Draft release ${tag} exists; rerun may update that draft.`;
  throw new Error(`Refusing to overwrite published release ${tag}.`);
}

export async function main(env = process.env, request = fetch) {
  const { GITHUB_REPOSITORY: repository, GITHUB_REF_NAME: tag, GH_TOKEN: token } = env;
  if (!repository || !tag || !token) {
    console.error("GITHUB_REPOSITORY, GITHUB_REF_NAME, and GH_TOKEN are required.");
    return 2;
  }
  try {
    console.log(await checkReleaseTarget(repository, tag, token, request));
    return 0;
  } catch (error) {
    console.error(error.message);
    return 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = await main();
}
