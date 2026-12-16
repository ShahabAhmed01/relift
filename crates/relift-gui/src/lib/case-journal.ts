export const CASE_TEXT_LIMITS = Object.freeze({
  sessionDir: 4096,
  actor: 256,
  note: 32 * 1024,
  tag: 128,
  rationale: 32 * 1024,
  exportPath: 4096
});

export const CASE_EVENT_PAGE_SIZE = 100;
export const CASE_MAX_EVENT_LIMIT = 200;

export const CASE_REVIEW_DECISIONS = [
  'approved',
  'rejected',
  'needs_review',
  'recovered',
  'partial',
  'false_positive'
] as const;

export type CaseReviewDecision = (typeof CASE_REVIEW_DECISIONS)[number];

export interface CaseEvent {
  schema: number;
  sequence: number;
  timestamp: string;
  kind: 'case_created' | 'note' | 'tag_added' | 'tag_removed' | 'review_decision';
  actor: string;
  summary: string;
  details: unknown;
  previous_hash: string;
  hash: string;
}

export interface CaseReview {
  candidate_id: number;
  decision: CaseReviewDecision;
  rationale: string;
  timestamp: string;
}

export interface CaseJournalView {
  schema: number;
  session_id: string;
  integrity: 'verified';
  integrity_note: string;
  event_count: number;
  events_shown: number;
  events_truncated: boolean;
  events: CaseEvent[];
  head_hash: string;
  note_count: number;
  tags: string[];
  total_tags: number;
  tags_truncated: boolean;
  decisions: CaseReview[];
  total_decisions: number;
  decisions_truncated: boolean;
}

export interface CaseStatus {
  session_dir: string;
  initialized: boolean;
  journal: CaseJournalView | null;
}

export interface CaseVerification {
  session_id: string;
  valid: boolean;
  event_count: number;
  head_hash: string;
  note: string;
}

export interface CaseExportResult {
  path: string;
  event_count: number;
  head_hash: string;
}

export interface CaseReviewInput {
  sessionDir: string;
  actor: string;
  candidateId: number;
  decision: string;
  rationale: string;
}

/**
 * Match the backend's trimmed-text and Unicode scalar-count rules before IPC.
 * Notes and rationales may contain newlines and tabs; identities, tags, and
 * paths may not contain control characters.
 */
export function normalizeCaseText(
  value: string,
  field: string,
  maxCharacters: number,
  allowMultiline = false
): string {
  const trimmed = value.trim();
  if (!trimmed) throw new Error(`${field} is required.`);
  if (Array.from(trimmed).length > maxCharacters) {
    throw new Error(`${field} must be ${maxCharacters.toLocaleString()} characters or fewer.`);
  }
  const controls = allowMultiline
    ? /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/
    : /[\u0000-\u001f\u007f-\u009f]/;
  if (controls.test(trimmed)) {
    throw new Error(`${field} contains a disallowed control character.`);
  }
  return trimmed;
}

export function normalizeActor(actor: string): string {
  return normalizeCaseText(actor, 'Actor', CASE_TEXT_LIMITS.actor);
}

export function normalizeNote(note: string): string {
  return normalizeCaseText(note, 'Note', CASE_TEXT_LIMITS.note, true);
}

export function normalizeTag(tag: string): string {
  return normalizeCaseText(tag, 'Tag', CASE_TEXT_LIMITS.tag);
}

export function normalizeSessionDir(sessionDir: string): string {
  return normalizeCaseText(sessionDir, 'Session directory', CASE_TEXT_LIMITS.sessionDir);
}

export function caseInitializationRequest(sessionDir: string, actor: string) {
  return Object.freeze({
    session_dir: normalizeSessionDir(sessionDir),
    actor: normalizeActor(actor)
  });
}

export function caseNoteRequest(sessionDir: string, actor: string, note: string) {
  return Object.freeze({
    session_dir: normalizeSessionDir(sessionDir),
    actor: normalizeActor(actor),
    note: normalizeNote(note)
  });
}

export function caseTagRequest(sessionDir: string, actor: string, tag: string) {
  return Object.freeze({
    session_dir: normalizeSessionDir(sessionDir),
    actor: normalizeActor(actor),
    tag: normalizeTag(tag)
  });
}

export function caseReviewRequest(input: CaseReviewInput) {
  if (!Number.isSafeInteger(input.candidateId) || input.candidateId <= 0) {
    throw new Error('Candidate ID must be a positive whole number.');
  }
  if (!(CASE_REVIEW_DECISIONS as readonly string[]).includes(input.decision)) {
    throw new Error('Choose a supported review decision.');
  }
  return Object.freeze({
    session_dir: normalizeSessionDir(input.sessionDir),
    actor: normalizeActor(input.actor),
    candidate_id: input.candidateId,
    decision: input.decision as CaseReviewDecision,
    rationale: normalizeCaseText(
      input.rationale,
      'Review rationale',
      CASE_TEXT_LIMITS.rationale,
      true
    )
  });
}

export function reviewDecisionLabel(decision: string): string {
  return decision
    .split('_')
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ');
}

export function caseEventKindLabel(kind: CaseEvent['kind']): string {
  const labels: Record<CaseEvent['kind'], string> = {
    case_created: 'Case created',
    note: 'Note',
    tag_added: 'Tag added',
    tag_removed: 'Tag removed',
    review_decision: 'Candidate review'
  };
  return labels[kind];
}

export function characterCount(value: string): number {
  return Array.from(value).length;
}
