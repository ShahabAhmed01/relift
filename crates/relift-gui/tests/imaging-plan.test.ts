import assert from 'node:assert/strict';
import test from 'node:test';
import {
  imageCommandOptions,
  imagingRequestMatches,
  snapshotImagingRequest,
  type ImagingRequestInput
} from '../src/lib/imaging-plan.ts';

function requestInput(overrides: Partial<ImagingRequestInput> = {}): ImagingRequestInput {
  return {
    source: '/evidence/source.dd',
    dest: '/recovery/source-image.dd',
    source_kind: 'image',
    verify: true,
    resume: false,
    ...overrides
  };
}

test('new-image payloads preserve create-new and verification options', () => {
  const input = requestInput({ source: '  /evidence/source.dd  ', dest: '  /recovery/copy.dd  ' });
  const reviewed = snapshotImagingRequest(input);
  const payload = imageCommandOptions(reviewed, { destination: true, rawDevice: false });

  assert.deepEqual(payload, {
    source: '/evidence/source.dd',
    dest: '/recovery/copy.dd',
    source_kind: 'image',
    verify: true,
    resume: false,
    allow_raw_device: false,
    confirm: true
  });
  assert.ok(Object.isFrozen(reviewed));
  assert.ok(Object.isFrozen(payload));
});

test('resume uses the same reviewed source and original destination path', () => {
  const reviewed = snapshotImagingRequest(requestInput({ resume: true, verify: false }));
  const payload = imageCommandOptions(reviewed, { destination: true, rawDevice: false });

  assert.equal(payload.resume, true);
  assert.equal(payload.verify, false);
  assert.equal(payload.source, '/evidence/source.dd');
  assert.equal(payload.dest, '/recovery/source-image.dd');
  assert.equal(payload.confirm, true);
});

test('a write payload cannot be built without destination confirmation', () => {
  const reviewed = snapshotImagingRequest(requestInput());
  assert.throws(
    () => imageCommandOptions(reviewed, { destination: false, rawDevice: false }),
    /different physical volume/
  );
});

test('raw-device consent is explicit and separate from write confirmation', () => {
  const reviewed = snapshotImagingRequest(requestInput({
    source: String.raw`\\.\PhysicalDrive2`,
    source_kind: 'raw'
  }));

  assert.throws(
    () => imageCommandOptions(reviewed, { destination: true, rawDevice: false }),
    /exact raw device/
  );
  const payload = imageCommandOptions(reviewed, { destination: true, rawDevice: true });
  assert.equal(payload.allow_raw_device, true);
  assert.equal(payload.confirm, true);
});

test('image sources never acquire raw-device consent accidentally', () => {
  const reviewed = snapshotImagingRequest(requestInput());
  const payload = imageCommandOptions(reviewed, { destination: true, rawDevice: true });
  assert.equal(payload.allow_raw_device, false);
});

test('editing any reviewed field makes the confirmation stale', () => {
  const current = requestInput();
  const reviewed = snapshotImagingRequest(current);
  assert.equal(imagingRequestMatches(reviewed, current), true);

  for (const changed of [
    requestInput({ source: '/evidence/other.dd' }),
    requestInput({ dest: '/recovery/other.dd' }),
    requestInput({ source_kind: 'raw' }),
    requestInput({ verify: false }),
    requestInput({ resume: true })
  ]) {
    assert.equal(imagingRequestMatches(reviewed, changed), false);
  }
});

test('empty and identical source/destination paths fail before invocation', () => {
  assert.throws(() => snapshotImagingRequest(requestInput({ source: '   ' })), /Select a source/);
  assert.throws(() => snapshotImagingRequest(requestInput({ dest: '   ' })), /destination image path/);
  assert.throws(
    () => snapshotImagingRequest(requestInput({ source: '/same/path.dd', dest: '/same/path.dd' })),
    /must differ/
  );
});
