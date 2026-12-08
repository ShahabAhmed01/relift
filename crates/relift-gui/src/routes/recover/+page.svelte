<script lang="ts">
  import { onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import { invoke } from '@tauri-apps/api/core';
  import { listen } from '@tauri-apps/api/event';
  import { open } from '@tauri-apps/plugin-dialog';
  import { 
    CheckCircle, 
    AlertTriangle, 
    XCircle, 
    Folder, 
    Download, 
    RotateCcw,
    HardDrive,
    FileText,
    Eye,
    Loader2
  } from '@lucide/svelte';

  // Types
  interface SessionInfo {
    session_dir: string;
    source_path: string;
    source_kind: string;
  }

  interface RecoverySummary {
    destination: string;
    dry_run: boolean;
    considered: number;
    attempted: number;
    succeeded: number;
    partial: number;
    failed: number;
    skipped: number;
    bytes_written: number;
    bytes_written_human: string;
    bytes_planned: number;
    bytes_planned_human: string;
    mapfile: string | null;
    map_incomplete: number;
    allow_map_partial: boolean;
    warnings: string[];
  }

  interface RecoveryProgress {
    index: number;
    total: number;
    percent: number;
  }

  // State
  let summary = $state<RecoverySummary | null>(null);
  let dryRun = $state<RecoverySummary | null>(null);
  let recovering = $state(false);
  let planning = $state(false);
  let progress = $state<RecoveryProgress>({ index: 0, total: 0, percent: 0 });
  let results: Array<{name: string; status: string; path?: string; note?: string}> = $state([]);
  let rawConfirmed = $state(false);
  let mapfile = $state('');
  let allowMapPartial = $state(false);

  // Computed
  let hasFailures = $derived(summary !== null && (summary.failed > 0 || summary.partial > 0));
  let successRate = $derived(
    summary && summary.attempted > 0
      ? Math.round((summary.succeeded / summary.attempted) * 100)
      : 0
  );

  function formatBytes(bytes: number): string {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
  }

  function sessionInfo(): SessionInfo {
    const session = JSON.parse(sessionStorage.getItem('relift_session') || '{}');
    if (!session.session_dir) throw new Error('Session not found');
    return session as SessionInfo;
  }

  async function ensureRawConfirmed(): Promise<boolean> {
    const session = sessionInfo();
    if (session.source_kind !== 'raw_device') return true;
    if (rawConfirmed) return true;
    rawConfirmed = confirm(
      `"${session.source_path}" is a physical disk.\n\n` +
      'Relift opens it strictly READ-ONLY. Confirm this is the correct device ' +
      'and that you want to read from it again for recovery?'
    );
    return rawConfirmed;
  }

  async function pickDestination(): Promise<string | null> {
    return await invoke<string>('select_directory');
  }

  async function pickMapfile() {
    const path = await open({
      multiple: false,
      filters: [
        { name: 'ddrescue Mapfiles', extensions: ['map', 'txt'] },
        { name: 'All Files', extensions: ['*'] }
      ]
    });
    if (path) {
      mapfile = Array.isArray(path) ? path[0] : path;
      allowMapPartial = false;
    }
  }

  function clearMapfile() {
    mapfile = '';
    allowMapPartial = false;
  }

  async function runRecovery(dest: string, dryRunMode: boolean): Promise<RecoverySummary> {
    const session = sessionInfo();
    if (!(await ensureRawConfirmed())) {
      throw new Error('Raw device access was not confirmed; recovery cancelled.');
    }
    return await invoke<RecoverySummary>('recover_cmd', {
      options: {
        session_dir: session.session_dir,
        dest,
        verify: true,
        dry_run: dryRunMode,
        allow_raw_device: rawConfirmed,
        mapfile: mapfile.trim() || null,
        allow_map_partial: allowMapPartial
      }
    });
  }

  async function startDryRun() {
    if (planning || recovering) return;
    planning = true;
    dryRun = null;
    try {
      const dest = await pickDestination();
      if (!dest) return;
      dryRun = await runRecovery(dest, true);
    } catch (e) {
      console.error('Dry run failed:', e);
      alert(`Dry run failed: ${e}`);
    } finally {
      planning = false;
    }
  }

  async function startRecovery() {
    if (planning || recovering) return;
    // Always show a dry-run plan before writing anything.
    planning = true;
    dryRun = null;
    let dest: string | null = null;
    try {
      dest = await pickDestination();
      if (!dest) return;
      dryRun = await runRecovery(dest, true);
    } catch (e) {
      console.error('Dry run failed:', e);
      alert(`Dry run failed: ${e}`);
      return;
    } finally {
      planning = false;
    }

    const plan = dryRun;
    if (!plan) return;
    const mapNote = plan.map_incomplete > 0
      ? `\n\nWarning: ${plan.map_incomplete} file(s) touch non-rescued ranges. ` +
        (plan.allow_map_partial
          ? 'Missing bytes will be zero-filled; those outputs are partial and never verified.'
          : 'Those files will be skipped.')
      : '';
    const proceed = confirm(
      `Dry run plan: write ${plan.attempted} file(s), about ${plan.bytes_planned_human}, ` +
      `to:\n${plan.destination}${mapNote}\n\nStart the real recovery now?`
    );
    if (!proceed) return;

    recovering = true;
    results = [];
    dryRun = null;

    try {
      const unlisten = await listen<RecoveryProgress>('recover-progress', (event) => {
        progress = event.payload;
      });

      summary = await runRecovery(dest, false);

      unlisten();
      recovering = false;
    } catch (e) {
      console.error('Recovery failed:', e);
      recovering = false;
      alert(`Recovery failed: ${e}`);
    }
  }

  function goHome() {
    sessionStorage.removeItem('relift_session');
    goto('/');
  }

  onMount(async () => {
    const stored = sessionStorage.getItem('relift_session');
    if (!stored) {
      goto('/');
    }
  });
</script>

<div class="min-h-screen flex flex-col">
  <!-- Header -->
  <header class="border-b border-border px-4 py-3 flex items-center justify-between">
    <div class="flex items-center gap-3">
      <button class="btn-ghost p-2" onclick={goHome} aria-label="Home">
        <RotateCcw class="w-5 h-5" />
      </button>
      <img src="/brand/relift-mark.svg" alt="" class="w-8 h-8 rounded-lg" />
      <div>
        <h1 class="text-lg font-semibold text-text">Recovery</h1>
        <p class="text-xs text-text-muted">Select destination and recover files</p>
      </div>
    </div>
  </header>

  <!-- Main Content -->
  <main class="flex-1 overflow-auto p-4 max-w-3xl mx-auto w-full">
    {#if recovering}
      <!-- Recovery in Progress -->
      <section class="card p-6 text-center">
        <div class="w-16 h-16 rounded-full bg-accent-muted flex items-center justify-center mx-auto mb-4">
          <Loader2 class="w-8 h-8 text-accent animate-spin" />
        </div>
        <h2 class="text-lg font-semibold text-text mb-2">Recovering files…</h2>
        <p class="text-text-muted mb-6">{progress.index} / {progress.total}</p>
        
        <div class="progress-bar max-w-md mx-auto mb-4">
          <div class="progress-fill" style="width: {progress.percent}%"></div>
        </div>
        
        <p class="text-sm text-text-muted">{progress.percent}% complete</p>
      </section>
    {:else if summary}
      <!-- Recovery Complete -->
      <section class="card p-6 space-y-6">
        <div class="text-center">
          <div class={`w-16 h-16 rounded-full flex items-center justify-center mx-auto mb-4 ${
            hasFailures ? 'bg-warning-muted' : 'bg-success-muted'
          }`}>
            {#if hasFailures}
              <AlertTriangle class="w-8 h-8 text-warning" />
            {:else}
              <CheckCircle class="w-8 h-8 text-success" />
            {/if}
          </div>
          <h2 class="text-xl font-semibold text-text mb-1">
            {hasFailures ? 'Recovery completed with issues' : 'Recovery completed successfully'}
          </h2>
          <p class="text-text-muted">{successRate}% success rate</p>
        </div>

        <dl class="grid grid-cols-2 gap-4">
          <div class="card p-4 text-center">
            <p class="text-3xl font-bold text-success">{summary.succeeded}</p>
            <p class="text-sm text-text-muted">Recovered</p>
          </div>
          <div class="card p-4 text-center">
            <p class="text-3xl font-bold text-warning">{summary.partial}</p>
            <p class="text-sm text-text-muted">Partial</p>
          </div>
          <div class="card p-4 text-center">
            <p class="text-3xl font-bold text-error">{summary.failed}</p>
            <p class="text-sm text-text-muted">Failed</p>
          </div>
          <div class="card p-4 text-center">
            <p class="text-3xl font-bold text-text">{formatBytes(summary.bytes_written)}</p>
            <p class="text-sm text-text-muted">Bytes written</p>
          </div>
        </dl>

        {#if summary.map_incomplete > 0}
          <div class="card p-4 border-border/50 bg-warning-muted/30">
            <h3 class="text-sm font-medium text-warning flex items-center gap-2 mb-2">
              <AlertTriangle class="w-4 h-4" />
              Incomplete source coverage
            </h3>
            <p class="text-sm text-text-muted">
              {summary.map_incomplete} candidate(s) touched bad or unfinished ranges in the
              recovery map.
              {#if summary.allow_map_partial}
                Missing bytes were zero-filled; these outputs are partial and are never
                marked verified.
              {:else}
                These candidates were skipped. Use a rescued image or explicitly enable
                zero-filled partial output.
              {/if}
            </p>
          </div>
        {/if}

        {#if summary.warnings.length}
          <div class="card p-4 border-border/50 bg-warning-muted/30">
            <h3 class="text-sm font-medium text-warning flex items-center gap-2 mb-2">
              <AlertTriangle class="w-4 h-4" />
              Warnings
            </h3>
            <ul class="text-sm text-text-muted space-y-1">
              {#each summary.warnings as warning}
                <li class="flex items-start gap-2">
                  <XCircle class="w-4 h-4 flex-shrink-0 mt-0.5" />
                  <span>{warning}</span>
                </li>
              {/each}
            </ul>
          </div>
        {/if}

        <div class="flex gap-3 pt-4">
          <button class="btn-secondary flex-1" onclick={() => goto('/results')}>
            <RotateCcw class="w-4 h-4" />
            Back to results
          </button>
          <button class="btn-primary flex-1" onclick={goHome}>
            <HardDrive class="w-4 h-4" />
            New recovery
          </button>
        </div>
      </section>
    {:else}
      <!-- Destination Selection -->
      <section class="card p-6 space-y-6">
        <div class="text-center">
          <div class="w-16 h-16 rounded-full bg-accent-muted flex items-center justify-center mx-auto mb-4">
            <Download class="w-8 h-8 text-accent" />
          </div>
          <h2 class="text-xl font-semibold text-text mb-1">Choose recovery destination</h2>
          <p class="text-text-muted">Select a folder on a <strong>different physical drive</strong> than the source</p>
        </div>

        <div class="space-y-4">
          <div>
            <label class="label" for="recovery-destination">Destination folder</label>
            <div class="flex gap-2">
              <input
                id="recovery-destination"
                type="text"
                placeholder="Click Browse to select destination…"
                readonly
                class="input flex-1 bg-surface"
              />
              <button class="btn-secondary" onclick={startRecovery}>
                <Folder class="w-4 h-4" />
                Browse…
              </button>
            </div>
            <p class="text-xs text-text-muted mt-1">
              Must be on a different physical drive from the source. 
              Relift will verify this before writing.
            </p>
          </div>

          <div>
            <label class="label" for="recovery-mapfile">Damaged-media mapfile (optional)</label>
            <div class="flex gap-2">
              <input
                id="recovery-mapfile"
                type="text"
                placeholder="No mapfile — read the whole source"
                readonly
                value={mapfile}
                class="input flex-1 bg-surface"
              />
              <button class="btn-secondary" onclick={pickMapfile}>
                <Folder class="w-4 h-4" />
                Browse…
              </button>
              {#if mapfile}
                <button class="btn-ghost px-3" onclick={clearMapfile} aria-label="Clear mapfile">
                  <XCircle class="w-4 h-4" />
                </button>
              {/if}
            </div>
            <p class="text-xs text-text-muted mt-1">
              Use a ddrescue-compatible map from a damaged-drive rescue. Files touching
              bad or unfinished ranges are skipped by default.
            </p>
            <label class="flex items-center gap-2 mt-2 text-sm text-text">
              <input
                type="checkbox"
                bind:checked={allowMapPartial}
                disabled={!mapfile}
              />
              <span>
                Zero-fill missing ranges for map-incomplete files
                <span class="text-text-muted">(partial, never verified)</span>
              </span>
            </label>
          </div>

          <div class="card p-4 border-border/50 bg-warning-muted/30">
            <h3 class="text-sm font-medium text-warning flex items-center gap-2 mb-2">
              <AlertTriangle class="w-4 h-4" />
              Safety reminder
            </h3>
            <ul class="text-sm text-text-muted space-y-1">
              <li class="flex items-start gap-2">
                <CheckCircle class="w-4 h-4 flex-shrink-0 text-success mt-0.5" />
                <span>Never recover to the same drive you're scanning</span>
              </li>
              <li class="flex items-start gap-2">
                <CheckCircle class="w-4 h-4 flex-shrink-0 text-success mt-0.5" />
                <span>Verify destination has enough free space</span>
              </li>
              <li class="flex items-start gap-2">
                <CheckCircle class="w-4 h-4 flex-shrink-0 text-success mt-0.5" />
                <span>SHA-256 verification runs automatically after recovery</span>
              </li>
            </ul>
          </div>
        </div>

        {#if dryRun}
          <div class="card p-4 border-border/50 bg-accent-muted/30 mt-4">
            <h3 class="text-sm font-medium text-text mb-2 flex items-center gap-2">
              <Eye class="w-4 h-4 text-accent" />
              Dry-run plan — nothing was written yet
            </h3>
            <dl class="grid grid-cols-2 gap-2 text-sm">
              <dt class="text-text-muted">Destination</dt>
              <dd class="text-text truncate" title={dryRun.destination}>{dryRun.destination}</dd>
              <dt class="text-text-muted">Files to write</dt>
              <dd class="text-text">{dryRun.attempted}</dd>
              <dt class="text-text-muted">Planned bytes</dt>
              <dd class="text-text monospace">{dryRun.bytes_planned_human}</dd>
              {#if dryRun.mapfile}
                <dt class="text-text-muted">Mapfile</dt>
                <dd class="text-text truncate" title={dryRun.mapfile}>{dryRun.mapfile}</dd>
                <dt class="text-text-muted">Map-incomplete</dt>
                <dd class="text-text">{dryRun.map_incomplete}{dryRun.allow_map_partial ? ' (zero-filled, unverified)' : ' (skipped)'}</dd>
              {/if}
            </dl>
            {#if dryRun.warnings.length}
              <ul class="text-sm text-text-muted space-y-1 mt-2">
                {#each dryRun.warnings as warning}
                  <li class="flex items-start gap-2">
                    <AlertTriangle class="w-4 h-4 flex-shrink-0 mt-0.5 text-warning" />
                    <span>{warning}</span>
                  </li>
                {/each}
              </ul>
            {/if}
          </div>
        {/if}

        <div class="pt-4 flex gap-3">
          <button class="btn-secondary flex-1 min-h-[48px]" onclick={startDryRun} disabled={planning || recovering}>
            {#if planning}<Loader2 class="w-4 h-4 animate-spin" />{:else}<Eye class="w-4 h-4" />{/if}
            Preview plan (dry run)
          </button>
          <button class="btn-primary flex-1 min-h-[48px] text-base" onclick={startRecovery} disabled={planning || recovering}>
            <Download class="w-5 h-5" />
            Start recovery
          </button>
        </div>
      </section>
    {/if}
  </main>
</div>
