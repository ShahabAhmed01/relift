export type RescueMapStatus = 'good' | 'bad' | 'unknown';

export interface RescueMapRange {
  readonly pos: number;
  readonly size: number;
  readonly end: number;
  readonly status: RescueMapStatus;
}

export interface RescueMapSummary {
  readonly total_bytes: number;
  readonly total_bytes_human: string;
  readonly good_bytes: number;
  readonly good_bytes_human: string;
  readonly good_percent: number;
  readonly bad_bytes: number;
  readonly bad_bytes_human: string;
  readonly bad_percent: number;
  readonly unknown_bytes: number;
  readonly unknown_bytes_human: string;
  readonly unknown_percent: number;
  readonly run_count: number;
  readonly ranges: readonly RescueMapRange[];
  readonly ranges_truncated: boolean;
}

export function formatRescueBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / Math.pow(1024, index)).toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

/** Percentages are byte accounting, never a recovery/coverage score. */
export function rescueMapPercent(bytes: number, totalBytes: number): number {
  if (!Number.isFinite(bytes) || !Number.isFinite(totalBytes) || bytes <= 0 || totalBytes <= 0) {
    return 0;
  }
  return Math.max(0, Math.min(100, bytes * 100 / totalBytes));
}

export function formatRescuePercent(percent: number): string {
  if (!Number.isFinite(percent) || percent <= 0) return '0.0%';
  return `${Math.max(0, Math.min(100, percent)).toFixed(1)}%`;
}

export function formatRescueRange(range: Pick<RescueMapRange, 'pos' | 'end'>): string {
  const start = Math.max(0, Math.floor(range.pos)).toString(16);
  const end = Math.max(0, Math.floor(range.end)).toString(16);
  return `[0x${start}, 0x${end})`;
}

export function rescueMapStatusLabel(status: RescueMapStatus): string {
  switch (status) {
    case 'good': return 'Good';
    case 'bad': return 'Bad';
    case 'unknown': return 'Unknown / not rescued';
  }
}

/**
 * Small frontend counterpart used by tests and offline map previews. The
 * backend remains authoritative for parsed mapfiles and bounds the range list.
 */
export function summarizeRescueMapRanges(
  ranges: readonly RescueMapRange[],
  totalBytes: number
): RescueMapSummary {
  let good = 0;
  let bad = 0;
  let unknown = 0;
  for (const range of ranges) {
    if (range.status === 'good') good += range.size;
    else if (range.status === 'bad') bad += range.size;
    else unknown += range.size;
  }
  return Object.freeze({
    total_bytes: totalBytes,
    total_bytes_human: formatRescueBytes(totalBytes),
    good_bytes: good,
    good_bytes_human: formatRescueBytes(good),
    good_percent: rescueMapPercent(good, totalBytes),
    bad_bytes: bad,
    bad_bytes_human: formatRescueBytes(bad),
    bad_percent: rescueMapPercent(bad, totalBytes),
    unknown_bytes: unknown,
    unknown_bytes_human: formatRescueBytes(unknown),
    unknown_percent: rescueMapPercent(unknown, totalBytes),
    run_count: ranges.length,
    ranges: Object.freeze([...ranges]),
    ranges_truncated: false
  });
}
