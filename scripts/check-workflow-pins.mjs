#!/usr/bin/env node
// Supply-chain guard: every remote GitHub Actions reference must be pinned to a
// full 40-character commit SHA. Local reusable workflows (`./...`) are allowed.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const workflowDir = '.github/workflows';
const sha = /^[0-9a-f]{40}$/;
let checked = 0;
const violations = [];

for (const entry of readdirSync(workflowDir, { withFileTypes: true })) {
  if (!entry.isFile() || !/\.ya?ml$/.test(entry.name)) continue;
  const path = join(workflowDir, entry.name);
  const lines = readFileSync(path, 'utf8').split(/\r?\n/);
  lines.forEach((line, index) => {
    const match = line.match(/^\s*(?:-\s*)?uses:\s*([^\s#]+)/);
    if (!match) return;
    const reference = match[1];
    if (reference.startsWith('./')) return;
    checked += 1;
    const at = reference.lastIndexOf('@');
    if (at < 0 || !sha.test(reference.slice(at + 1))) {
      violations.push(`${path}:${index + 1}: ${reference}`);
    }
  });
}

if (violations.length > 0) {
  console.error('Workflow actions must be pinned to a full 40-character commit SHA:');
  for (const violation of violations) console.error(`  ${violation}`);
  process.exit(1);
}

console.log(`Workflow pin check passed: ${checked} remote action reference(s) pinned.`);
