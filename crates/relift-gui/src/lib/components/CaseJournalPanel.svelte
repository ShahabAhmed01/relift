<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { save } from '@tauri-apps/plugin-dialog';
  import {
    AlertTriangle,
    CheckCircle,
    Download,
    Loader2,
    Plus,
    RefreshCw,
    ShieldCheck,
    Tag,
    Trash2,
    X
  } from '@lucide/svelte';
  import {
    CASE_EVENT_PAGE_SIZE,
    CASE_REVIEW_DECISIONS,
    caseEventKindLabel,
    caseInitializationRequest,
    caseNoteRequest,
    caseReviewRequest,
    caseTagRequest,
    reviewDecisionLabel,
    type CaseExportResult,
    type CaseJournalView,
    type CaseReviewDecision,
    type CaseStatus,
    type CaseVerification
  } from '../case-journal';

  interface Props {
    sessionDir: string;
    candidate?: { id: number; name: string } | null;
    onclose: () => void;
  }

  let { sessionDir, candidate = null, onclose }: Props = $props();

  let loading = $state(true);
  let busy = $state(false);
  let exporting = $state(false);
  let error = $state('');
  let notice = $state('');
  let status = $state<CaseStatus | null>(null);
  let verification = $state<CaseVerification | null>(null);

  let actor = $state('');
  let note = $state('');
  let tag = $state('');
  let reviewCandidateId = $state<number | undefined>(undefined);
  let reviewDecision = $state<CaseReviewDecision>('approved');
  let reviewRationale = $state('');

  const journal = $derived(status?.journal ?? null);
  const initialized = $derived(status?.initialized === true);
  const effectiveReviewId = $derived.by(() => {
    if (typeof reviewCandidateId === 'number' && Number.isFinite(reviewCandidateId)) {
      return reviewCandidateId;
    }
    return candidate?.id ?? 0;
  });

  function rejectLine(result: unknown): string {
    return result === null || result === undefined ? 'failed' : String(result);
  }

  async function loadStatus() {
    loading = true;
    error = '';
    try {
      status = await invoke<CaseStatus>('case_status_cmd', {
        request: { session_dir: sessionDir, limit: CASE_EVENT_PAGE_SIZE }
      });
      verification = null;
    } catch (e) {
      status = null;
      error = rejectLine(e);
    } finally {
      loading = false;
    }
  }

  async function initializeCase() {
    busy = true;
    error = '';
    notice = '';
    try {
      const request = caseInitializationRequest(sessionDir, actor);
      const view = await invoke<CaseJournalView>('case_init_cmd', { request });
      status = { session_dir: sessionDir, initialized: true, journal: view };
      verification = null;
      notice = 'Case journal initialized and its hash chain verified.';
    } catch (e) {
      error = rejectLine(e);
    } finally {
      busy = false;
    }
  }

  async function updateJournal(command: string, request: object, success: string): Promise<boolean> {
    busy = true;
    error = '';
    notice = '';
    try {
      const view = await invoke<CaseJournalView>(command, { request });
      status = { session_dir: sessionDir, initialized: true, journal: view };
      verification = null;
      notice = success;
      return true;
    } catch (e) {
      error = rejectLine(e);
      return false;
    } finally {
      busy = false;
    }
  }

  async function submitNote() {
    if (await updateJournal('case_note_cmd', caseNoteRequest(sessionDir, actor, note), 'Durable note appended.')) {
      note = '';
    }
  }

  async function addTag() {
    if (await updateJournal('case_tag_add_cmd', caseTagRequest(sessionDir, actor, tag), 'Tag appended.')) {
      tag = '';
    }
  }

  async function removeTag(name: string) {
    await updateJournal('case_tag_remove_cmd', caseTagRequest(sessionDir, actor, name), `Tag "${name}" removed.`);
  }

  async function submitReview() {
    const request = caseReviewRequest({
      sessionDir,
      actor,
      candidateId: effectiveReviewId,
      decision: reviewDecision,
      rationale: reviewRationale
    });
    if (await updateJournal('case_review_cmd', request, 'Candidate review recorded.')) {
      reviewRationale = '';
    }
  }

  async function verifyJournal() {
    busy = true;
    error = '';
    notice = '';
    try {
      verification = await invoke<CaseVerification>('case_verify_cmd', {
        request: { session_dir: sessionDir }
      });
    } catch (e) {
      verification = null;
      error = rejectLine(e);
    } finally {
      busy = false;
    }
  }

  async function exportJournal() {
    if (exporting) return;
    error = '';
    notice = '';
    try {
      const destination = await save({
        defaultPath: 'case-journal.json',
        filters: [{ name: 'JSON', extensions: ['json'] }]
      });
      if (!destination) return;
      exporting = true;
      const result = await invoke<CaseExportResult>('case_export_cmd', {
        request: { session_dir: sessionDir, out: destination, confirm: true }
      });
      notice = `Exported ${result.event_count} case event(s) to ${result.path}.`;
    } catch (e) {
      error = rejectLine(e);
    } finally {
      exporting = false;
    }
  }

  onMount(() => {
    void loadStatus();
  });
</script>

<div class="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm" role="presentation">
  <div
    class="h-full w-full max-w-xl overflow-y-auto bg-surface border-l border-border shadow-lg"
    role="dialog"
    aria-modal="true"
    aria-labelledby="case-journal-heading"
  >
    <header class="sticky top-0 z-10 border-b border-border bg-surface px-4 py-3 flex items-start justify-between gap-3">
      <div class="min-w-0">
        <h2 id="case-journal-heading" class="font-semibold text-text flex items-center gap-2">
          <ShieldCheck class="w-5 h-5 text-accent" /> Case journal
        </h2>
        <p class="text-xs text-text-muted mt-1 break-all" title={sessionDir}>{sessionDir}</p>
      </div>
      <div class="flex items-center gap-1">
        <button class="btn-ghost p-2" onclick={() => void loadStatus()} disabled={busy || loading} aria-label="Reload case journal">
          <RefreshCw class="w-4 h-4" />
        </button>
        <button class="btn-ghost p-2" onclick={onclose} aria-label="Close case journal">
          <X class="w-5 h-5" />
        </button>
      </div>
    </header>

    <div class="p-4 space-y-4">
      {#if error}
        <div class="card p-3 border-border/50 bg-error-muted/30 flex items-start gap-2" role="alert">
          <AlertTriangle class="w-4 h-4 text-error flex-shrink-0 mt-0.5" />
          <p class="text-sm text-error break-words">{error}</p>
        </div>
      {/if}
      {#if notice}
        <div class="card p-3 border-border/50 bg-success-muted/30 flex items-start gap-2" role="status">
          <CheckCircle class="w-4 h-4 text-success flex-shrink-0 mt-0.5" />
          <p class="text-sm text-text break-words">{notice}</p>
        </div>
      {/if}

      {#if loading}
        <div class="p-8 text-center text-text-muted">
          <Loader2 class="w-6 h-6 animate-spin mx-auto mb-2 text-accent" />
          <p class="text-sm">Verifying the case journal…</p>
        </div>
      {:else if status}
        {#if !initialized}
          <div class="card p-3 space-y-3">
            <div>
              <h3 class="text-sm font-medium text-text">No case journal yet</h3>
              <p class="text-xs text-text-muted mt-1">
                Initialize an append-only, SHA-256-linked journal for this session. Initialization is explicit and
                never happens implicitly during status checks.
              </p>
            </div>
            <div>
              <label class="label" for="case-init-actor">Examiner</label>
              <input
                id="case-init-actor"
                class="input"
                type="text"
                maxlength={256}
                placeholder="Name or role recorded with each event"
                bind:value={actor}
              />
            </div>
            <button class="btn-primary w-full" onclick={() => void initializeCase()} disabled={busy || !actor.trim()}>
              {#if busy}<Loader2 class="w-4 h-4 animate-spin" />{:else}<Plus class="w-4 h-4" />{/if}
              Initialize case journal
            </button>
          </div>
        {:else if journal}
          <div class="card p-3 space-y-2">
            <div class="flex flex-wrap items-center gap-2 text-xs">
              <span class="badge badge-success">Chain verified</span>
              <span class="text-text-muted">{journal.event_count} event(s)</span>
              <span class="text-text-muted">{journal.note_count} note(s)</span>
              <span class="text-text-muted">{journal.total_decisions} decision(s)</span>
            </div>
            <p class="text-xs text-text-muted">{journal.integrity_note}</p>
            <p class="text-xs font-mono text-text-subtle break-all" title={journal.head_hash}>
              head {journal.head_hash.slice(0, 16)}…
            </p>
            <div class="flex flex-wrap gap-2">
              <button class="btn-secondary text-xs" onclick={() => void verifyJournal()} disabled={busy}>
                <ShieldCheck class="w-3.5 h-3.5" /> Verify chain
              </button>
              <button class="btn-secondary text-xs" onclick={() => void exportJournal()} disabled={busy || exporting}>
                {#if exporting}<Loader2 class="w-3.5 h-3.5 animate-spin" />{:else}<Download class="w-3.5 h-3.5" />{/if}
                Export journal
              </button>
            </div>
            {#if verification}
              <p class="text-xs text-success">
                Verified {verification.event_count} event(s) for session {verification.session_id}.
              </p>
            {/if}
          </div>

          <div class="card p-3 space-y-3">
            <div>
              <label class="label" for="case-actor">Examiner for new entries</label>
              <input id="case-actor" class="input" type="text" maxlength={256} bind:value={actor} />
              <p class="text-xs text-text-muted mt-1">Every note, tag change, and review records this name.</p>
            </div>
          </div>

          <div class="card p-3 space-y-3">
            <h3 class="text-sm font-medium text-text">Add note</h3>
            <label class="sr-only" for="case-note">Case note</label>
            <textarea id="case-note" class="input min-h-20" rows={3} bind:value={note} placeholder="Observation, decision, or handoff note"></textarea>
            <button class="btn-secondary text-xs" onclick={() => void submitNote()} disabled={busy || !actor.trim()}>
              <Plus class="w-3.5 h-3.5" /> Append note
            </button>
          </div>

          <div class="card p-3 space-y-3">
            <h3 class="text-sm font-medium text-text">Tags</h3>
            <div class="flex gap-2">
              <div class="flex-1">
                <label class="sr-only" for="case-tag">Tag</label>
                <input id="case-tag" class="input" type="text" maxlength={128} bind:value={tag} placeholder="e.g. priority-photos" />
              </div>
              <button class="btn-secondary text-xs" onclick={() => void addTag()} disabled={busy || !actor.trim() || !tag.trim()}>
                <Tag class="w-3.5 h-3.5" /> Add
              </button>
            </div>
            {#if journal.tags.length}
              <ul class="flex flex-wrap gap-2">
                {#each journal.tags as name (name)}
                  <li class="inline-flex items-center gap-1 rounded-full border border-border px-2 py-0.5 text-xs text-text">
                    {name}
                    <button
                      class="text-text-muted hover:text-error"
                      onclick={() => void removeTag(name)}
                      disabled={busy || !actor.trim()}
                      aria-label={`Remove tag ${name}`}
                    ><Trash2 class="w-3 h-3" /></button>
                  </li>
                {/each}
              </ul>
              {#if journal.tags_truncated}
                <p class="text-xs text-warning">Showing {journal.tags.length} of {journal.total_tags} tags.</p>
              {/if}
            {:else}
              <p class="text-xs text-text-muted">No tags recorded.</p>
            {/if}
          </div>

          <div class="card p-3 space-y-3">
            <h3 class="text-sm font-medium text-text">Candidate review</h3>
            {#if candidate}
              <p class="text-xs text-text-muted">
                Reviewing <span class="font-medium text-text">{candidate.name}</span> (candidate #{candidate.id})
              </p>
            {/if}
            <div class="grid grid-cols-2 gap-2">
              <div>
                <label class="label" for="case-review-id">Candidate ID</label>
                <input
                  id="case-review-id"
                  class="input"
                  type="number"
                  min="1"
                  step="1"
                  placeholder={candidate ? String(candidate.id) : '42'}
                  bind:value={reviewCandidateId}
                />
              </div>
              <div>
                <label class="label" for="case-review-decision">Decision</label>
                <select id="case-review-decision" class="input" bind:value={reviewDecision}>
                  {#each CASE_REVIEW_DECISIONS as option}
                    <option value={option}>{reviewDecisionLabel(option)}</option>
                  {/each}
                </select>
              </div>
            </div>
            <div>
              <label class="label" for="case-review-rationale">Rationale</label>
              <textarea
                id="case-review-rationale"
                class="input min-h-20"
                rows={3}
                bind:value={reviewRationale}
                placeholder="Why this candidate was approved, rejected, or flagged"
              ></textarea>
            </div>
            <button
              class="btn-secondary text-xs"
              onclick={() => void submitReview()}
              disabled={busy || !actor.trim() || !reviewRationale.trim()}
            >
              <CheckCircle class="w-3.5 h-3.5" /> Record review
            </button>
            {#if journal.decisions.length}
              <ul class="space-y-2">
                {#each journal.decisions as decision (decision.candidate_id)}
                  <li class="rounded border border-border p-2 text-xs">
                    <div class="flex flex-wrap items-center gap-2">
                      <span class="font-medium text-text">#{decision.candidate_id}</span>
                      <span class="badge">{reviewDecisionLabel(decision.decision)}</span>
                      <span class="text-text-subtle">{decision.timestamp}</span>
                    </div>
                    <p class="text-text-muted mt-1 whitespace-pre-wrap break-words">{decision.rationale}</p>
                  </li>
                {/each}
              </ul>
              {#if journal.decisions_truncated}
                <p class="text-xs text-warning">
                  Showing {journal.decisions.length} of {journal.total_decisions} reviewed candidates.
                </p>
              {/if}
            {/if}
          </div>

          <div class="card p-3 space-y-2">
            <div class="flex items-center justify-between gap-2">
              <h3 class="text-sm font-medium text-text">Journal history</h3>
              <span class="text-xs text-text-muted">newest first</span>
            </div>
            {#if journal.events_truncated}
              <p class="text-xs text-warning">
                Showing the latest {journal.events.length} of {journal.event_count} events.
              </p>
            {/if}
            <ol class="space-y-2">
              {#each [...journal.events].reverse() as event (event.sequence)}
                <li class="rounded border border-border p-2">
                  <div class="flex flex-wrap items-center gap-2 text-xs">
                    <span class="monospace text-text-subtle">#{event.sequence}</span>
                    <span class="font-medium text-text">{caseEventKindLabel(event.kind)}</span>
                    <span class="text-text-muted">{event.actor}</span>
                    <span class="text-text-subtle">{event.timestamp}</span>
                  </div>
                  <p class="text-xs text-text-muted mt-1 whitespace-pre-wrap break-words">{event.summary}</p>
                </li>
              {/each}
            </ol>
          </div>
        {/if}
      {/if}
    </div>
  </div>
</div>
