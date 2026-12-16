import assert from 'node:assert/strict';
import test from 'node:test';
import {
  canRequestRescueCancellation,
  rescueCommandOptions,
  rescuePhaseForError,
  rescueRequestMatches,
  snapshotRescueRequest,
  type RescueRequestInput
} from '../src/lib/rescue-plan.ts';

function requestInput(overrides: Partial<RescueRequestInput> = {}): RescueRequestInput {
  return {
    session_dir: '  /cases/session  ',
    source: '  /evidence/source.dd  ',
    source_kind: 'image',
    domain_mapfile: '  /cases/photos.map  ',
    dest: '  /rescue/priority.img  ',
    mapfile: '  /rescue/priority-output.map  ',
    ...overrides
  };
}

test('rescue review snapshots are immutable and preserve separate domain/output paths', () => {
  const input = requestInput();
  const reviewed = snapshotRescueRequest(input);
  input.session_dir = '/changed/session';
  input.source = '/changed/source';
  input.domain_mapfile = '/changed/domain.map';
  input.dest = '/changed/image.img';
  input.mapfile = '/changed/output.map';

  assert.deepEqual(reviewed, {
    session_dir: '/cases/session',
    source: '/evidence/source.dd',
    source_kind: 'image',
    domain_mapfile: '/cases/photos.map',
    dest: '/rescue/priority.img',
    mapfile: '/rescue/priority-output.map'
  });
  assert.ok(Object.isFrozen(reviewed));
  assert.throws(() => {
    (reviewed as { dest: string }).dest = '/mutation.img';
  }, TypeError);

  const payload = rescueCommandOptions(reviewed, { write: true, rawDevice: false });
  assert.deepEqual(payload, {
    session_dir: '/cases/session',
    domain_mapfile: '/cases/photos.map',
    dest: '/rescue/priority.img',
    mapfile: '/rescue/priority-output.map',
    allow_raw_device: false,
    confirm: true
  });
  assert.ok(Object.isFrozen(payload));
  assert.equal('resume' in payload, false);
});

test('write consent and raw-device consent are independent fail-closed gates', () => {
  const image = snapshotRescueRequest(requestInput());
  assert.throws(
    () => rescueCommandOptions(image, { write: false, rawDevice: false }),
    /separate storage/
  );

  const raw = snapshotRescueRequest(requestInput({
    source: String.raw`\\.\PhysicalDrive2`,
    source_kind: 'raw_device'
  }));
  assert.throws(
    () => rescueCommandOptions(raw, { write: true, rawDevice: false }),
    /exact raw device/
  );
  const payload = rescueCommandOptions(raw, { write: true, rawDevice: true });
  assert.equal(payload.allow_raw_device, true);
  assert.equal(payload.confirm, true);

  // A stray raw checkbox can never turn an image session into raw consent.
  const imagePayload = rescueCommandOptions(image, { write: true, rawDevice: true });
  assert.equal(imagePayload.allow_raw_device, false);
});

test('all session, source, domain, and output edits invalidate an immutable review', () => {
  const reviewed = snapshotRescueRequest(requestInput());
  assert.equal(rescueRequestMatches(reviewed, requestInput()), true);
  for (const changed of [
    requestInput({ session_dir: '/other/session' }),
    requestInput({ source: '/other/source.img' }),
    requestInput({ source_kind: 'raw_device' }),
    requestInput({ domain_mapfile: '/other/domain.map' }),
    requestInput({ dest: '/other/output.img' }),
    requestInput({ mapfile: '/other/output.map' })
  ]) {
    assert.equal(rescueRequestMatches(reviewed, changed), false);
  }
});

test('empty and aliased paths are rejected before invocation', () => {
  for (const overrides of [
    { session_dir: ' ' },
    { source: ' ' },
    { domain_mapfile: ' ' },
    { dest: ' ' },
    { mapfile: ' ' }
  ]) {
    assert.throws(() => snapshotRescueRequest(requestInput(overrides)));
  }
  assert.throws(
    () => snapshotRescueRequest(requestInput({ dest: '/same', mapfile: '/same' })),
    /different files/
  );
  assert.throws(
    () => snapshotRescueRequest(requestInput({ domain_mapfile: '/same', dest: '/same' })),
    /differ from the input domain/
  );
});

test('cancellation state changes only for an active request and explicit backend cancellation', () => {
  assert.equal(canRequestRescueCancellation('setup', false), false);
  assert.equal(canRequestRescueCancellation('running', false), true);
  assert.equal(canRequestRescueCancellation('running', true), false);
  assert.equal(canRequestRescueCancellation('complete', false), false);
  assert.equal(canRequestRescueCancellation('cancelled', false), false);

  assert.equal(
    rescuePhaseForError('priority-domain rescue cancelled; outputs are incomplete', true),
    'cancelled'
  );
  assert.equal(
    rescuePhaseForError('priority-domain rescue cancelled; outputs are incomplete', false),
    'error'
  );
  assert.equal(rescuePhaseForError('unsafe destination', true), 'error');
});
