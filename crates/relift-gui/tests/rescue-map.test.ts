import assert from 'node:assert/strict';
import test from 'node:test';
import {
  formatRescueBytes,
  formatRescuePercent,
  formatRescueRange,
  rescueMapPercent,
  rescueMapStatusLabel,
  summarizeRescueMapRanges,
  type RescueMapRange
} from '../src/lib/rescue-map.ts';

const ranges: RescueMapRange[] = [
  { pos: 0, size: 1024, end: 1024, status: 'good' },
  { pos: 1024, size: 512, end: 1536, status: 'bad' },
  { pos: 1536, size: 2560, end: 4096, status: 'unknown' }
];

test('map summaries account for good, bad, and unknown bytes with source-sized denominators', () => {
  const summary = summarizeRescueMapRanges(ranges, 4096);
  assert.equal(summary.total_bytes, 4096);
  assert.equal(summary.good_bytes, 1024);
  assert.equal(summary.bad_bytes, 512);
  assert.equal(summary.unknown_bytes, 2560);
  assert.equal(summary.good_percent, 25);
  assert.equal(summary.bad_percent, 12.5);
  assert.equal(summary.unknown_percent, 62.5);
  assert.equal(summary.good_percent + summary.bad_percent + summary.unknown_percent, 100);
  assert.equal(summary.run_count, 3);
  assert.equal(summary.ranges_truncated, false);
  assert.ok(Object.isFrozen(summary));
  assert.ok(Object.isFrozen(summary.ranges));
});

test('map percentages are not coverage scores and handle empty or invalid totals safely', () => {
  assert.equal(rescueMapPercent(0, 0), 0);
  assert.equal(rescueMapPercent(100, 0), 0);
  assert.equal(rescueMapPercent(-1, 100), 0);
  assert.equal(rescueMapPercent(Number.NaN, 100), 0);
  assert.equal(rescueMapPercent(200, 100), 100);
  assert.equal(formatRescuePercent(12.5), '12.5%');
  assert.equal(formatRescuePercent(Number.POSITIVE_INFINITY), '0.0%');
  const empty = summarizeRescueMapRanges([], 0);
  assert.equal(empty.good_percent, 0);
  assert.equal(empty.unknown_percent, 0);
});

test('range labels expose status and exclusive byte ends for accessible table rendering', () => {
  assert.equal(formatRescueRange(ranges[0]), '[0x0, 0x400)');
  assert.equal(formatRescueRange(ranges[2]), '[0x600, 0x1000)');
  assert.equal(formatRescueBytes(1024), '1.0 KiB');
  assert.equal(rescueMapStatusLabel('good'), 'Good');
  assert.equal(rescueMapStatusLabel('bad'), 'Bad');
  assert.equal(rescueMapStatusLabel('unknown'), 'Unknown / not rescued');
});
