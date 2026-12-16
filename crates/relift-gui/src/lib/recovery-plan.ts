export interface CandidateSelectionRule {
  search: string;
  category: string;
  confidence: string;
  high_confidence: boolean;
}

export interface RecoveryRequestSnapshot {
  readonly session_dir: string;
  readonly dest: string;
  readonly ids: readonly number[];
  readonly selection_rules: readonly Readonly<CandidateSelectionRule>[];
  readonly excluded_ids: readonly number[];
  readonly verify: true;
  readonly mapfile: string | null;
  readonly allow_map_partial: boolean;
}

export interface RecoveryRequestInput {
  session_dir: string;
  dest: string;
  ids: Iterable<number>;
  selection_rules: readonly CandidateSelectionRule[];
  excluded_ids: Iterable<number>;
  mapfile: string;
  allow_map_partial: boolean;
}

export type RecoveryCommandOptions = RecoveryRequestSnapshot & {
  readonly dry_run: boolean;
  readonly confirm: boolean;
  readonly allow_raw_device: boolean;
};

export interface CompletedRecoveryDryRun<Summary> {
  readonly request: RecoveryRequestSnapshot;
  readonly summary: Summary;
}

/** Capture the complete reviewed plan, including every mutable collection. */
export function snapshotRecoveryRequest(input: RecoveryRequestInput): RecoveryRequestSnapshot {
  const mapfile = input.mapfile.trim() || null;
  if (input.allow_map_partial && !mapfile) {
    throw new Error('Zero-filled partial recovery requires a mapfile.');
  }

  return Object.freeze({
    session_dir: input.session_dir,
    dest: input.dest,
    ids: Object.freeze(Array.from(input.ids)),
    selection_rules: Object.freeze(
      input.selection_rules.map((rule) => Object.freeze({ ...rule }))
    ),
    excluded_ids: Object.freeze(Array.from(input.excluded_ids)),
    verify: true as const,
    mapfile,
    allow_map_partial: input.allow_map_partial
  });
}

/** Retain the exact snapshot after a standalone or review-button dry run. */
export async function runRecoveryDryRun<Summary>(
  input: RecoveryRequestInput,
  run: (request: RecoveryRequestSnapshot) => Promise<Summary>
): Promise<CompletedRecoveryDryRun<Summary>> {
  const request = snapshotRecoveryRequest(input);
  const summary = await run(request);
  return Object.freeze({ request, summary });
}

/** Build either phase from the same snapshot; only the reviewed write confirms. */
export function recoveryCommandOptions(
  request: RecoveryRequestSnapshot,
  dryRun: boolean,
  allowRawDevice: boolean
): RecoveryCommandOptions {
  return Object.freeze({
    ...request,
    dry_run: dryRun,
    confirm: !dryRun,
    allow_raw_device: allowRawDevice
  });
}
