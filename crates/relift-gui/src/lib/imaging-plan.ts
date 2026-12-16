export type ImagingSourceKind = 'image' | 'raw';

export interface ImagingRequestInput {
  source: string;
  dest: string;
  source_kind: ImagingSourceKind;
  verify: boolean;
  resume: boolean;
}

export interface ImagingRequestSnapshot {
  readonly source: string;
  readonly dest: string;
  readonly source_kind: ImagingSourceKind;
  readonly verify: boolean;
  readonly resume: boolean;
}

export interface ImagingConfirmation {
  /** The user reviewed the write outputs and physical-volume separation. */
  readonly destination: boolean;
  /** Required only for a raw source; confirms the exact read-only device path. */
  readonly rawDevice: boolean;
}

export type ImageCommandOptions = ImagingRequestSnapshot & {
  readonly allow_raw_device: boolean;
  readonly confirm: true;
};

/** Freeze the exact source, destination, and options shown in the review step. */
export function snapshotImagingRequest(input: ImagingRequestInput): ImagingRequestSnapshot {
  const source = input.source.trim();
  const dest = input.dest.trim();
  if (!source) throw new Error('Select a source image or raw device.');
  if (!dest) throw new Error('Choose a destination image path.');
  if (source === dest) throw new Error('The destination image must differ from the source.');

  return Object.freeze({
    source,
    dest,
    source_kind: input.source_kind,
    verify: input.verify,
    resume: input.resume
  });
}

/** Detect edits that would make an already-open review stale. */
export function imagingRequestMatches(
  reviewed: ImagingRequestSnapshot,
  current: ImagingRequestInput
): boolean {
  return reviewed.source === current.source.trim()
    && reviewed.dest === current.dest.trim()
    && reviewed.source_kind === current.source_kind
    && reviewed.verify === current.verify
    && reviewed.resume === current.resume;
}

/**
 * Build a write payload only after all required review checkboxes are set.
 * Raw consent is never inferred from a device-list selection alone.
 */
export function imageCommandOptions(
  reviewed: ImagingRequestSnapshot,
  confirmation: ImagingConfirmation
): ImageCommandOptions {
  if (!confirmation.destination) {
    throw new Error('Confirm the reviewed outputs and different physical volume before imaging.');
  }
  if (reviewed.source_kind === 'raw' && !confirmation.rawDevice) {
    throw new Error('Confirm the exact raw device before opening it read-only.');
  }

  return Object.freeze({
    ...reviewed,
    allow_raw_device: reviewed.source_kind === 'raw',
    confirm: true as const
  });
}
