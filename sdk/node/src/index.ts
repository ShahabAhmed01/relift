/**
 * relift-js — Node.js SDK for Relift.
 *
 * A typed TypeScript client for the Relift free, open-source, read-only data
 * recovery tool. It shells out to the `relift` CLI and parses its JSON output.
 *
 * Read-only by construction: it never writes to a source device and relies on
 * the CLI's own destination-safety checks.
 */

import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";

export const DEFAULT_RELIFT_BIN = "relift";

export class ReliftError extends Error {
  constructor(public readonly exitCode: number, message: string) {
    super(message);
    this.name = "ReliftError";
  }
}

export class ReliftNotFound extends Error {
  constructor(binary: string) {
    super(`relift binary not found: ${binary}. Install Relift or pass the absolute path.`);
    this.name = "ReliftNotFound";
  }
}

export interface Confidence {
  label: string;
  score: number;
  reasons: string[];
}

export interface Candidate {
  id: number;
  name: string;
  path: string;
  size: number;
  format: string;
  category: string;
  method: string;
  state: string;
  complete: boolean;
  filesystem: string;
  confidence: Confidence;
  created?: string;
  modified?: string;
  deleted?: string;
  record_id?: string;
  content_sha256?: string;
  entropy?: number;
  validation: string[];
  notes: string[];

  get isRecoverable(): boolean {
    return ["verified", "likely", "partial"].includes(this.confidence.label);
  }

  get displayPath(): string {
    const p = this.path.replace(/^\/+/, "");
    if (!p) return this.name;
    if (!this.name) return p;
    return `${p}/${this.name}`;
  }
}

export interface ScanResult {
  source: string;
  sessionDir: string;
  summary: unknown;
  status: string;
  filesystems: unknown[];
  warnings: string[];
}

export interface RecoveryResult {
  destination: string;
  considered: number;
  attempted: number;
  succeeded: number;
  partial: number;
  failed: number;
  skipped: number;
  bytesWritten: number;
  dryRun: boolean;
  results: unknown[];
  warnings: string[];
}

export interface ReliftClientOptions {
  binary?: string;
}

export class ReliftClient {
  private readonly binary: string;

  constructor(options: ReliftClientOptions = {}) {
    this.binary = options.binary ?? DEFAULT_RELIFT_BIN;
    if (!existsSync(this.binary)) {
      // May still be on PATH; execFileSync will surface ENOENT at call time.
      void 0;
    }
  }

  private run(args: string[], jsonOut = true): unknown {
    const cmd = [this.binary, ...args];
    if (jsonOut) cmd.push("--json");
    try {
      const stdout = execFileSync(cmd[0], cmd.slice(1), {
        encoding: "utf8",
        maxBuffer: 64 * 1024 * 1024,
      }).trim();
      if (!jsonOut) return stdout;
      if (!stdout) return null;
      return JSON.parse(stdout);
    } catch (err: unknown) {
      const e = err as { status?: number; stdout?: Buffer; stderr?: Buffer; message: string };
      const detail =
        (e.stderr ? e.stderr.toString() : "") || (e.stdout ? e.stdout.toString() : "") || e.message;
      throw new ReliftError(
        e.status ?? -1,
        `relift ${cmd.slice(1).join(" ")} exited ${e.status ?? -1}: ${detail}`,
      );
    }
  }

  scan(
    source: string,
    sessionDir: string,
    opts: {
      deep?: boolean;
      carve?: boolean;
      fragmented?: boolean;
      unallocated?: boolean;
      ntfsExtraFound?: boolean;
      journal?: boolean;
      carveFormats?: string[];
      minConfidence?: string;
      resume?: boolean;
      jobs?: number;
    } = {},
  ): ScanResult {
    const args: string[] = [
      "scan",
      source,
      "--session",
      sessionDir,
      "--min-confidence",
      opts.minConfidence ?? "likely",
    ];
    if (opts.deep) args.push("--mode", "deep");
    else if (opts.carve) args.push("--carve");
    if (opts.fragmented) args.push("--fragmented");
    if (opts.unallocated) args.push("--unallocated");
    if (opts.ntfsExtraFound) args.push("--ntfs-extra-found");
    if (opts.journal === false) args.push("--no-journal");
    for (const f of opts.carveFormats ?? []) args.push("--carve-format", f);
    if (opts.resume) args.push("--resume");
    if (opts.jobs != null && opts.jobs > 1) args.push("--jobs", String(opts.jobs));

    const data = this.run(args) as Record<string, unknown>;
    return {
      source: String(data.source ?? source),
      sessionDir,
      summary: data.summary ?? {},
      status: String(data.status ?? ""),
      filesystems: Array.isArray(data.filesystems) ? data.filesystems : [],
      warnings: Array.isArray(data.warnings) ? data.warnings : [],
    };
  }

  listCandidates(
    sessionDir: string,
    opts: {
      ext?: string[];
      format?: string[];
      name?: string[];
      path?: string[];
      minConfidence?: string;
      size?: string;
      entropy?: string;
      state?: string;
      page?: number;
      pageSize?: number;
    } = {},
  ): Candidate[] {
    const page = opts.page ?? 1;
    const pageSize = opts.pageSize ?? 100;
    const args: string[] = ["list", sessionDir, "--page", String(page), "--page-size", String(pageSize)];
    const pushFilter = (key: string, values: string[] | undefined) => {
      if (values) args.push("--filter", `${key}:${values.join(",")}`);
    };
    pushFilter("ext", opts.ext);
    pushFilter("format", opts.format);
    pushFilter("name", opts.name);
    pushFilter("path", opts.path);
    if (opts.minConfidence) args.push("--filter", `min_confidence:${opts.minConfidence}`);
    if (opts.size) args.push("--filter", `size:${opts.size}`);
    if (opts.entropy) args.push("--filter", `entropy:${opts.entropy}`);
    if (opts.state) args.push("--filter", `state:${opts.state}`);

    const data = this.run(args) as Record<string, unknown>;
    const cands = Array.isArray(data.candidates) ? data.candidates : [];
    return cands.map((c: unknown) => this.#parseCandidate(c as Record<string, unknown>));
  }

  recover(
    sessionDir: string,
    dest: string,
    opts: {
      ids?: number[];
      selectionFile?: string;
      minConfidence?: string;
      ext?: string[];
      dryRun?: boolean;
      verify?: boolean;
      allowMapPartial?: boolean;
    } = {},
  ): RecoveryResult {
    const args: string[] = ["recover", sessionDir, "--dest", dest];
    if (opts.dryRun !== false) args.push("--dry-run");
    if (opts.verify === false) args.push("--no-verify");
    if (opts.allowMapPartial) args.push("--allow-map-partial");
    if (opts.minConfidence) args.push("--min-confidence", opts.minConfidence);
    for (const id of opts.ids ?? []) args.push("--id", String(id));
    if (opts.selectionFile) args.push("--selection-file", opts.selectionFile);
    if (opts.ext) args.push("--filter", `ext:${opts.ext.join(",")}`);

    const data = this.run(args) as Record<string, unknown>;
    return {
      destination: String(data.destination ?? dest),
      considered: Number(data.considered ?? 0),
      attempted: Number(data.attempted ?? 0),
      succeeded: Number(data.succeeded ?? 0),
      partial: Number(data.partial ?? 0),
      failed: Number(data.failed ?? 0),
      skipped: Number(data.skipped ?? 0),
      bytesWritten: Number(data.bytes_written ?? 0),
      dryRun: Boolean(data.dry_run ?? true),
      results: Array.isArray(data.results) ? data.results : [],
      warnings: Array.isArray(data.warnings) ? data.warnings : [],
    };
  }

  unlock(
    source: string,
    out: string,
    unlock: string,
    opts: {
      credType?: string;
      cred?: string;
      credFile?: string;
    } = {},
  ): Record<string, unknown> {
    const args: string[] = ["unlock", source, "--unlock", unlock, "--out", out];
    if (opts.credType) args.push("--unlock-cred-type", opts.credType);
    if (opts.cred) args.push("--unlock-cred", opts.cred);
    if (opts.credFile) args.push("--unlock-cred-file", opts.credFile);
    return this.run(args) as Record<string, unknown>;
  }

  report(sessionDir: string, out: string, fmt = "html"): string {
    this.run(["report", sessionDir, "--format", fmt, "--out", out], false);
    return out;
  }

  devices(): unknown[] {
    const data = this.run(["devices"]);
    return Array.isArray(data) ? data : [];
  }

  doctor(): Record<string, unknown> {
    return this.run(["doctor"]) as Record<string, unknown>;
  }

  version(): string {
    const data = this.run(["--version"]);
    if (data && typeof data === "object" && "version" in data) {
      return String((data as Record<string, unknown>).version);
    }
    return String(data ?? "").trim();
  }

  #parseCandidate(c: Record<string, unknown>): Candidate {
    const conf = (c.confidence ?? {}) as Record<string, unknown>;
    return {
      id: Number(c.id ?? 0),
      name: String(c.name ?? ""),
      path: String(c.path ?? ""),
      size: Number(c.size ?? 0),
      format: String(c.format ?? ""),
      category: String(c.category ?? ""),
      method: String(c.method ?? ""),
      state: String(c.state ?? ""),
      complete: Boolean(c.complete ?? false),
      filesystem: String(c.filesystem ?? ""),
      confidence: {
        label: String(conf.label ?? "unverified"),
        score: Number(conf.score ?? 0),
        reasons: Array.isArray(conf.reasons) ? conf.reasons.map(String) : [],
      },
      created: c.created as string | undefined,
      modified: c.modified as string | undefined,
      deleted: c.deleted as string | undefined,
      record_id: c.record_id as string | undefined,
      content_sha256: c.content_sha256 as string | undefined,
      entropy: c.entropy as number | undefined,
      validation: Array.isArray(c.validation) ? c.validation.map(String) : [],
      notes: Array.isArray(c.notes) ? c.notes.map(String) : [],
    };
  }
}
