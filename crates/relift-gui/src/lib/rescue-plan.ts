export type RescueSourceKind = 'image' | 'raw_device';

export interface RescueRequestInput {
  session_dir: string;
  /** Source metadata captured by the session inspection, shown in review. */
  source: string;
  source_kind: RescueSourceKind;
  domain_mapfile: string;
  dest: string;
  mapfile: string;
}

export interface RescueRequestSnapshot {
  readonly session_dir: string;
  readonly source: string;
  readonly source_kind: RescueSourceKind;
  readonly domain_mapfile: string;
  readonly dest: string;
  readonly mapfile: string;
}

export interface RescueConfirmation {
  /** The exact new image/map paths and separate storage were reviewed. */
  readonly write: boolean;
  /** Required for a raw source; never inferred from a device selection. */
  readonly rawDevice: boolean;
}

export interface RescueCommandOptions {
  readonly session_dir: string;
  readonly domain_mapfile: string;
  readonly dest: string;
  readonly mapfile: string;
  readonly allow_raw_device: boolean;
  readonly confirm: true;
}

/** Freeze every value shown in the review, including the inspected source. */
export function snapshotRescueRequest(input: RescueRequestInput): RescueRequestSnapshot {
  const sessionDir = input.session_dir.trim();
  const source = input.source.trim();
  const domainMapfile = input.domain_mapfile.trim();
  const dest = input.dest.trim();
  const mapfile = input.mapfile.trim();
  if (!sessionDir) throw new Error('Choose a scan session.');
  if (!source) throw new Error('Load the session to identify its source.');
  if (!domainMapfile) throw new Error('Choose a priority-domain mapfile.');
  if (!dest) throw new Error('Choose a new rescue image path.');
  if (!mapfile) throw new Error('Choose a new rescue mapfile path.');
  if (dest === mapfile) throw new Error('The rescue image and mapfile must be different files.');
  if (domainMapfile === dest || domainMapfile === mapfile) {
    throw new Error('The rescue outputs must differ from the input domain mapfile.');
  }

  return Object.freeze({
    session_dir: sessionDir,
    source,
    source_kind: input.source_kind,
    domain_mapfile: domainMapfile,
    dest,
    mapfile
  });
}

/** Any edit invalidates an already-open immutable review. */
export function rescueRequestMatches(
  reviewed: RescueRequestSnapshot,
  current: RescueRequestInput
): boolean {
  return reviewed.session_dir === current.session_dir.trim()
    && reviewed.source === current.source.trim()
    && reviewed.source_kind === current.source_kind
    && reviewed.domain_mapfile === current.domain_mapfile.trim()
    && reviewed.dest === current.dest.trim()
    && reviewed.mapfile === current.mapfile.trim();
}

/** Build a write payload only after independent write and raw-device consent. */
export function rescueCommandOptions(
  reviewed: RescueRequestSnapshot,
  confirmation: RescueConfirmation
): RescueCommandOptions {
  if (!confirmation.write) {
    throw new Error('Confirm the reviewed new image/map paths and separate storage before rescue.');
  }
  if (reviewed.source_kind === 'raw_device' && !confirmation.rawDevice) {
    throw new Error('Confirm the exact raw device before opening it read-only.');
  }

  return Object.freeze({
    session_dir: reviewed.session_dir,
    domain_mapfile: reviewed.domain_mapfile,
    dest: reviewed.dest,
    mapfile: reviewed.mapfile,
    allow_raw_device: reviewed.source_kind === 'raw_device',
    confirm: true as const
  });
}

export type RescueOperationPhase = 'setup' | 'running' | 'complete' | 'cancelled' | 'error';

export function canRequestRescueCancellation(
  phase: RescueOperationPhase,
  cancellationRequested: boolean
): boolean {
  return phase === 'running' && !cancellationRequested;
}

/** Only the backend's explicit cancellation error becomes a cancelled state. */
export function rescuePhaseForError(
  message: string,
  cancellationRequested: boolean
): Extract<RescueOperationPhase, 'cancelled' | 'error'> {
  return cancellationRequested && message.startsWith('priority-domain rescue cancelled')
    ? 'cancelled'
    : 'error';
}
