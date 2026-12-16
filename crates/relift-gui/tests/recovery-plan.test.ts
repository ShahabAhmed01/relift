import assert from 'node:assert/strict';
import test from 'node:test';
import {
  recoveryCommandOptions,
  runRecoveryDryRun,
  snapshotRecoveryRequest,
  type CandidateSelectionRule,
  type RecoveryRequestInput,
  type RecoveryRequestSnapshot
} from '../src/lib/recovery-plan.ts';

function requestInput(
  overrides: Partial<RecoveryRequestInput> = {}
): RecoveryRequestInput {
  return {
    session_dir: 'session',
    dest: 'recovery-destination',
    ids: [11, 12],
    selection_rules: [{
      search: 'photo',
      category: 'image',
      confidence: 'all',
      high_confidence: false
    }],
    excluded_ids: [12],
    mapfile: 'rescue.map',
    allow_map_partial: false,
    ...overrides
  };
}

test('strict map snapshots stay immutable and identical across dry-run and write', () => {
  const ids = [11, 12];
  const excludedIds = [12];
  const rules: CandidateSelectionRule[] = [{
    search: 'photo',
    category: 'image',
    confidence: 'all',
    high_confidence: false
  }];
  const input = requestInput({ ids, excluded_ids: excludedIds, selection_rules: rules });
  const snapshot = snapshotRecoveryRequest(input);

  ids.push(99);
  excludedIds.length = 0;
  rules[0].search = 'changed';
  input.dest = 'changed-after-review';
  input.mapfile = 'changed.map';

  assert.deepEqual(snapshot.ids, [11, 12]);
  assert.deepEqual(snapshot.excluded_ids, [12]);
  assert.equal(snapshot.selection_rules[0].search, 'photo');
  assert.equal(snapshot.dest, 'recovery-destination');
  assert.equal(snapshot.mapfile, 'rescue.map');
  assert.equal(snapshot.allow_map_partial, false);
  assert.ok(Object.isFrozen(snapshot));
  assert.ok(Object.isFrozen(snapshot.ids));
  assert.ok(Object.isFrozen(snapshot.selection_rules));
  assert.ok(Object.isFrozen(snapshot.selection_rules[0]));
  assert.ok(Object.isFrozen(snapshot.excluded_ids));

  const dryRun = recoveryCommandOptions(snapshot, true, false);
  const write = recoveryCommandOptions(snapshot, false, true);
  for (const options of [dryRun, write]) {
    assert.equal(options.session_dir, snapshot.session_dir);
    assert.equal(options.dest, snapshot.dest);
    assert.equal(options.mapfile, 'rescue.map');
    assert.equal(options.allow_map_partial, false);
    assert.equal(options.ids, snapshot.ids);
    assert.equal(options.selection_rules, snapshot.selection_rules);
    assert.equal(options.excluded_ids, snapshot.excluded_ids);
    assert.equal(options.verify, true);
  }
  assert.equal(dryRun.dry_run, true);
  assert.equal(dryRun.confirm, false);
  assert.equal(dryRun.allow_raw_device, false);
  assert.equal(write.dry_run, false);
  assert.equal(write.confirm, true);
  assert.equal(write.allow_raw_device, true);
});

test('partial map snapshots preserve the explicit zero-fill opt-in in both phases', () => {
  const snapshot = snapshotRecoveryRequest(requestInput({
    mapfile: '  damaged-drive.map  ',
    allow_map_partial: true
  }));

  assert.equal(snapshot.mapfile, 'damaged-drive.map');
  assert.equal(snapshot.allow_map_partial, true);
  const dryRun = recoveryCommandOptions(snapshot, true, false);
  const write = recoveryCommandOptions(snapshot, false, false);
  assert.equal(dryRun.mapfile, write.mapfile);
  assert.equal(dryRun.allow_map_partial, true);
  assert.equal(write.allow_map_partial, true);
  assert.equal(dryRun.confirm, false);
  assert.equal(write.confirm, true);
});

test('a standalone dry run retains its pending snapshot for Start recovery', async () => {
  let dryRunRequest: RecoveryRequestSnapshot | null = null;
  const completed = await runRecoveryDryRun(requestInput(), async (request) => {
    dryRunRequest = request;
    const options = recoveryCommandOptions(request, true, false);
    assert.equal(options.dry_run, true);
    assert.equal(options.confirm, false);
    return { attempted: 1, dry_run: options.dry_run };
  });
  const pendingRecoveryRequest = completed.request;
  assert.equal(dryRunRequest, pendingRecoveryRequest);
  assert.deepEqual(completed.summary, { attempted: 1, dry_run: true });
  assert.ok(Object.isFrozen(completed));

  // Later page edits cannot alter the request used by the modal's write action.
  const currentPageInput = requestInput({
    dest: 'different-destination',
    mapfile: 'different.map',
    allow_map_partial: true,
    ids: [500]
  });
  const write = recoveryCommandOptions(pendingRecoveryRequest, false, false);
  assert.notEqual(write.dest, currentPageInput.dest);
  assert.notEqual(write.mapfile, currentPageInput.mapfile);
  assert.notDeepEqual(write.ids, currentPageInput.ids);
  assert.equal(write.dest, 'recovery-destination');
  assert.equal(write.mapfile, 'rescue.map');
  assert.equal(write.allow_map_partial, false);
  assert.deepEqual(write.ids, [11, 12]);
  assert.equal(write.dry_run, false);
  assert.equal(write.confirm, true);
});

test('partial output cannot be snapshotted without a mapfile', () => {
  assert.throws(
    () => snapshotRecoveryRequest(requestInput({
      mapfile: '   ',
      allow_map_partial: true
    })),
    /requires a mapfile/
  );
});
