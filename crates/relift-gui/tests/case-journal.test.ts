import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CASE_MAX_EVENT_LIMIT,
  CASE_REVIEW_DECISIONS,
  CASE_TEXT_LIMITS,
  caseEventKindLabel,
  caseInitializationRequest,
  caseNoteRequest,
  caseReviewRequest,
  caseTagRequest,
  characterCount,
  normalizeActor,
  normalizeNote,
  normalizeTag,
  reviewDecisionLabel
} from '../src/lib/case-journal.ts';

test('case request helpers trim text and preserve the snake_case IPC contract', () => {
  const initialization = caseInitializationRequest('  /sessions/current  ', '  Examiner  ');
  assert.deepEqual(initialization, {
    session_dir: '/sessions/current',
    actor: 'Examiner'
  });
  assert.ok(Object.isFrozen(initialization));

  const note = caseNoteRequest('/sessions/current', 'Examiner', '  First line.\nSecond line.  ');
  assert.deepEqual(note, {
    session_dir: '/sessions/current',
    actor: 'Examiner',
    note: 'First line.\nSecond line.'
  });
  assert.ok(Object.isFrozen(note));

  const tag = caseTagRequest('/sessions/current', 'Examiner', '  priority-photos  ');
  assert.deepEqual(tag, {
    session_dir: '/sessions/current',
    actor: 'Examiner',
    tag: 'priority-photos'
  });
});

test('all and only supported candidate decisions produce validated review requests', () => {
  for (const decision of CASE_REVIEW_DECISIONS) {
    const request = caseReviewRequest({
      sessionDir: ' /sessions/current ',
      actor: ' Reviewer ',
      candidateId: 42,
      decision,
      rationale: '  Evidence examined.\nRationale retained.  '
    });
    assert.deepEqual(request, {
      session_dir: '/sessions/current',
      actor: 'Reviewer',
      candidate_id: 42,
      decision,
      rationale: 'Evidence examined.\nRationale retained.'
    });
    assert.ok(Object.isFrozen(request));
  }

  assert.throws(() => caseReviewRequest({
    sessionDir: '/sessions/current',
    actor: 'Reviewer',
    candidateId: 42,
    decision: 'maybe',
    rationale: 'Not allowed.'
  }), /supported review decision/);
});

test('review validation rejects missing, zero, fractional, and unsafe candidate IDs', () => {
  for (const candidateId of [0, -1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => caseReviewRequest({
      sessionDir: '/sessions/current',
      actor: 'Reviewer',
      candidateId,
      decision: 'approved',
      rationale: 'Checked.'
    }), /positive whole number/);
  }
  for (const rationale of ['', '   \n  ']) {
    assert.throws(() => caseReviewRequest({
      sessionDir: '/sessions/current',
      actor: 'Reviewer',
      candidateId: 42,
      decision: 'approved',
      rationale
    }), /Review rationale is required/);
  }
});

test('blank, oversized, and control-character fields fail closed', () => {
  for (const validate of [normalizeActor, normalizeNote, normalizeTag]) {
    assert.throws(() => validate('   '), /required/);
    assert.throws(() => validate('bad\u0000value'), /control character/);
  }
  assert.throws(() => normalizeActor('bad\nactor'), /control character/);
  assert.throws(() => normalizeTag('bad\ttag'), /control character/);
  assert.equal(normalizeNote('line one\nline two\tindented'), 'line one\nline two\tindented');
  assert.throws(
    () => normalizeActor('a'.repeat(CASE_TEXT_LIMITS.actor + 1)),
    /256 characters or fewer/
  );
  assert.throws(
    () => normalizeTag('x'.repeat(CASE_TEXT_LIMITS.tag + 1)),
    /128 characters or fewer/
  );
});

test('Unicode scalar counts and display labels remain deterministic', () => {
  // Match Rust's `str::chars()` count: combining marks are separate scalars.
  assert.equal(characterCount('A😀e\u0301'), 4);
  assert.equal(normalizeTag('  😀photos  '), '😀photos');
  assert.equal(reviewDecisionLabel('false_positive'), 'False Positive');
  assert.equal(reviewDecisionLabel('needs_review'), 'Needs Review');
  assert.equal(caseEventKindLabel('review_decision'), 'Candidate review');
  assert.equal(CASE_MAX_EVENT_LIMIT, 200);
});
