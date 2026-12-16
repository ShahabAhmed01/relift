<script lang="ts">
  import { onDestroy } from 'svelte';
  import { goto } from '$app/navigation';
  import { invoke } from '@tauri-apps/api/core';
  import { listen } from '@tauri-apps/api/event';
  import { open, save } from '@tauri-apps/plugin-dialog';
  import {
    AlertTriangle,
    ArrowLeft,
    CheckCircle,
    ChevronRight,
    FileText,
    Folder,
    HardDriveDownload,
    Info,
    Loader2,
    ShieldCheck,
    StopCircle,
    XCircle
  } from '@lucide/svelte';
  import RescueMapSummaryView from '../../lib/components/RescueMapSummary.svelte';
  import {
    formatRescueBytes,
    formatRescuePercent,
    rescueMapPercent,
    type RescueMapSummary
  } from '../../lib/rescue-map';
  import {
    canRequestRescueCancellation,
    rescueCommandOptions,
    rescuePhaseForError,
    rescueRequestMatches,
    snapshotRescueRequest,
    type RescueCommandOptions,
    type RescueOperationPhase,
    type RescueRequestInput,
    type RescueRequestSnapshot,
    type RescueSourceKind
  } from '../../lib/rescue-plan';

  interface RescueDomainInfo {
    session_dir: string;
    source_path: string;
    source_kind: string;
    source_size: number;
    source_size_human: string;
    domain_mapfile: string;
    map: RescueMapSummary;
    raw_identity_samples_in_domain: boolean;
  }

  interface RescueProgress {
    phase: string;
    pass: number;
    bytes: number;
    total: number;
    source_bytes: number;
    percent: number;
    elapsed_seconds: number;
  }

  interface RescuePhase {
    phase: string;
    pass: number;
    bytes: number;
    elapsed_seconds: number;
  }

  interface RescueResult {
    session_dir: string;
    source_path: string;
    domain_mapfile: string;
    path: string;
    mapfile_path: string;
    bytes: number;
    bytes_human: string;
    good_bytes: number;
    good_bytes_human: string;
    bad_bytes: number;
    bad_bytes_human: string;
    unknown_bytes: number;
    unknown_bytes_human: string;
    domain_bytes: number;
    domain_bytes_human: string;
    excluded_bytes: number;
    excluded_bytes_human: string;
    phases: RescuePhase[];
    map: RescueMapSummary;
    warnings: string[];
  }

  let sessionDir = $state('');
  let domainMapfile = $state('');
  let destination = $state('');
  let mapDestination = $state('');
  let domainInfo = $state<RescueDomainInfo | null>(null);
  let sourcePath = $state('');
  let sourceKind = $state<RescueSourceKind>('image');
  let inspecting = $state(false);
  let inspectError = $state('');
  let inspectionGeneration = 0;

  let phase = $state<RescueOperationPhase>('setup');
  let progress = $state<RescueProgress>({
    phase: 'copy', pass: 1, bytes: 0, total: 0, source_bytes: 0, percent: 0, elapsed_seconds: 0
  });
  let result = $state<RescueResult | null>(null);
  let errorMessage = $state('');
  let cancelError = $state('');
  let cancellationRequested = $state(false);
  let unlistenProgress: (() => void) | null = null;

  let reviewedPlan = $state<RescueRequestSnapshot | null>(null);
  let showReview = $state(false);
  let writeConfirmed = $state(false);
  let rawDeviceConfirmed = $state(false);

  let infoMatchesCurrent = $derived(
    domainInfo !== null
      && domainInfo.session_dir === sessionDir.trim()
      && domainInfo.domain_mapfile === domainMapfile.trim()
  );
  let canReview = $derived(
    infoMatchesCurrent
      && destination.trim().length > 0
      && mapDestination.trim().length > 0
      && phase !== 'running'
      && !inspecting
  );
  let reviewStartDisabled = $derived(
    !writeConfirmed || (reviewedPlan?.source_kind === 'raw_device' && !rawDeviceConfirmed)
  );
  let progressPercent = $derived(Math.max(0, Math.min(100, progress.percent)));

  function currentRequest(): RescueRequestInput {
    return {
      session_dir: sessionDir,
      source: sourcePath,
      source_kind: sourceKind,
      domain_mapfile: domainMapfile,
      dest: destination,
      mapfile: mapDestination
    };
  }

  function editConfiguration() {
    if (phase === 'running') return;
    if (phase !== 'setup') {
      phase = 'setup';
      result = null;
    }
    errorMessage = '';
    cancelError = '';
    reviewedPlan = null;
    showReview = false;
    writeConfirmed = false;
    rawDeviceConfirmed = false;
  }

  function invalidateInspection() {
    editConfiguration();
    inspectionGeneration += 1;
    domainInfo = null;
    sourcePath = '';
    sourceKind = 'image';
    inspectError = '';
  }

  async function chooseSession() {
    try {
      const selected = await open({
        title: 'Choose a Relift scan session directory',
        directory: true,
        multiple: false
      });
      if (selected) {
        invalidateInspection();
        sessionDir = Array.isArray(selected) ? selected[0] : selected;
      }
    } catch (error) {
      inspectError = `Session selection failed: ${String(error)}`;
    }
  }

  async function chooseDomain() {
    try {
      const selected = await open({
        title: 'Choose a ddrescue-compatible priority-domain map',
        multiple: false,
        directory: false,
        filters: [
          { name: 'Mapfiles', extensions: ['map', 'mapfile', 'txt'] },
          { name: 'All files', extensions: ['*'] }
        ]
      });
      if (selected) {
        invalidateInspection();
        domainMapfile = Array.isArray(selected) ? selected[0] : selected;
      }
    } catch (error) {
      inspectError = `Domain selection failed: ${String(error)}`;
    }
  }

  async function chooseDestination(isMap: boolean) {
    try {
      const selected = await save({
        title: isMap ? 'Choose a new rescue mapfile (existing files are refused)' : 'Choose a new rescue image (existing files are refused)',
        defaultPath: isMap ? (mapDestination || 'priority-rescue.map') : (destination || 'priority-rescue.img'),
        filters: isMap
          ? [{ name: 'Mapfiles', extensions: ['map', 'mapfile'] }, { name: 'All files', extensions: ['*'] }]
          : [{ name: 'Raw disk images', extensions: ['img', 'dd', 'raw'] }, { name: 'All files', extensions: ['*'] }]
      });
      if (selected) {
        editConfiguration();
        if (isMap) mapDestination = selected;
        else destination = selected;
      }
    } catch (error) {
      errorMessage = `Destination selection failed: ${String(error)}`;
    }
  }

  async function inspectDomain() {
    if (!sessionDir.trim() || !domainMapfile.trim() || inspecting) return;
    inspecting = true;
    inspectError = '';
    errorMessage = '';
    const generation = ++inspectionGeneration;
    try {
      const info = await invoke<RescueDomainInfo>('inspect_rescue_domain_cmd', {
        request: { session_dir: sessionDir.trim(), domain_mapfile: domainMapfile.trim() }
      });
      if (generation !== inspectionGeneration) return;
      domainInfo = info;
      sourcePath = info.source_path;
      sourceKind = info.source_kind === 'raw_device' ? 'raw_device' : 'image';
    } catch (error) {
      if (generation === inspectionGeneration) {
        domainInfo = null;
        sourcePath = '';
        inspectError = String(error);
      }
    } finally {
      if (generation === inspectionGeneration) inspecting = false;
    }
  }

  function openReview() {
    errorMessage = '';
    if (!infoMatchesCurrent) {
      errorMessage = 'Load the current session and domain map before reviewing the rescue.';
      return;
    }
    try {
      reviewedPlan = snapshotRescueRequest(currentRequest());
      writeConfirmed = false;
      rawDeviceConfirmed = false;
      showReview = true;
    } catch (error) {
      errorMessage = String(error);
    }
  }

  function closeReview() {
    showReview = false;
    reviewedPlan = null;
    writeConfirmed = false;
    rawDeviceConfirmed = false;
  }

  async function confirmAndStart() {
    if (!reviewedPlan || phase === 'running') return;
    if (!rescueRequestMatches(reviewedPlan, currentRequest())) {
      closeReview();
      errorMessage = 'The rescue plan changed. Inspect and review the updated paths again.';
      return;
    }
    let options: RescueCommandOptions;
    try {
      options = rescueCommandOptions(reviewedPlan, {
        write: writeConfirmed,
        rawDevice: rawDeviceConfirmed
      });
    } catch (error) {
      errorMessage = String(error);
      return;
    }
    closeReview();
    await startRescue(options);
  }

  async function startRescue(options: RescueCommandOptions) {
    phase = 'running';
    result = null;
    errorMessage = '';
    cancelError = '';
    cancellationRequested = false;
    progress = {
      phase: 'copy',
      pass: 1,
      bytes: 0,
      total: domainInfo?.map.good_bytes || 0,
      source_bytes: domainInfo?.source_size || 0,
      percent: 0,
      elapsed_seconds: 0
    };
    try {
      // Subscribe before invocation so no early phase event is lost. A failed
      // listener setup means no write command is sent.
      unlistenProgress = await listen<RescueProgress>('rescue-domain-progress', (event) => {
        progress = event.payload;
      });
      const summary = await invoke<RescueResult>('rescue_domain_cmd', { options });
      result = summary;
      progress = {
        phase: 'done',
        pass: 0,
        bytes: summary.good_bytes,
        total: summary.domain_bytes,
        source_bytes: summary.bytes,
        percent: rescueMapPercent(summary.good_bytes, summary.domain_bytes),
        elapsed_seconds: 0
      };
      phase = 'complete';
    } catch (error) {
      const message = String(error);
      phase = rescuePhaseForError(message, cancellationRequested);
      errorMessage = phase === 'cancelled' ? '' : message;
    } finally {
      cancellationRequested = false;
      unlistenProgress?.();
      unlistenProgress = null;
    }
  }

  async function cancelRescue() {
    if (!canRequestRescueCancellation(phase, cancellationRequested)) return;
    const approved = confirm(
      'Cancel priority-domain rescue at the next block boundary?\n\n' +
      'The new image and map may be incomplete. This desktop workflow does not resume them; choose new output paths before retrying.'
    );
    if (!approved) return;
    cancellationRequested = true;
    cancelError = '';
    try {
      await invoke('cancel_rescue_cmd');
    } catch (error) {
      cancellationRequested = false;
      cancelError = `Cancellation request failed: ${String(error)}`;
    }
  }

  function startAnother() {
    phase = 'setup';
    destination = '';
    mapDestination = '';
    result = null;
    errorMessage = '';
    cancelError = '';
    cancellationRequested = false;
    progress = { phase: 'copy', pass: 1, bytes: 0, total: 0, source_bytes: 0, percent: 0, elapsed_seconds: 0 };
  }

  function formatDuration(seconds: number): string {
    const whole = Math.max(0, Math.floor(seconds));
    const minutes = Math.floor(whole / 60);
    const secs = whole % 60;
    if (minutes) return `${minutes}m ${secs}s`;
    return `${secs}s`;
  }

  function phaseLabel(value: string): string {
    return ({ copy: 'Copy', trim: 'Trim', sweep: 'Sweep', scrape: 'Scrape', retry: 'Retry', done: 'Complete' } as Record<string, string>)[value] || value;
  }

  function handleKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape' && showReview) closeReview();
  }

  onDestroy(() => {
    unlistenProgress?.();
  });
</script>

<svelte:window onkeydown={handleKeydown} />

<div class="min-h-screen flex flex-col bg-bg">
  <header class="border-b border-border px-4 py-3 flex items-center justify-between gap-3">
    <div class="flex items-center gap-3 min-w-0">
      <button class="btn-ghost p-2 flex-shrink-0" onclick={() => goto('/image')} aria-label="Back to imaging" disabled={phase === 'running' || showReview}>
        <ArrowLeft class="w-5 h-5" />
      </button>
      <img src="/brand/relift-mark.svg" alt="" class="w-9 h-9 rounded-xl flex-shrink-0" />
      <div class="min-w-0">
        <h1 class="text-lg font-semibold text-text">Priority-domain rescue</h1>
        <p class="text-xs text-text-muted truncate">Read selected source extents first; keep every output separate</p>
      </div>
    </div>
    <span class="badge badge-warning hidden sm:inline-flex">Create new only</span>
  </header>

  <main class="flex-1 overflow-auto p-4 lg:p-6">
    <div class="max-w-6xl mx-auto space-y-4">
      <div class="p-4 rounded-lg bg-warning-muted border border-warning/30 flex items-start gap-3">
        <AlertTriangle class="w-5 h-5 text-warning flex-shrink-0 mt-0.5" />
        <div class="text-sm text-text">
          <strong>For damaged media, stop using the source.</strong> This workflow reads only the
          <strong>good-marked ranges</strong> in a domain map during acquisition. Other ranges stay
          zero-filled and unknown in the new image. It does not resume an interrupted rescue and does
          not claim complete file or filesystem recovery. Choose both outputs on a different physical volume.
        </div>
      </div>

      <form onsubmit={(event) => { event.preventDefault(); openReview(); }} class="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <fieldset disabled={phase === 'running' || showReview} class="min-w-0 space-y-4 border-0 p-0 m-0">
          <section class="card p-4" aria-labelledby="rescue-session-heading">
            <div class="flex items-start justify-between gap-3 mb-4">
              <div>
                <h2 id="rescue-session-heading" class="text-base font-medium text-text">1. Load the scan session and domain</h2>
                <p class="text-xs text-text-muted mt-1">The source comes from the session, not a separately editable path. Inspection reads session/map files only; source I/O waits for review.</p>
              </div>
              <HardDriveDownload class="w-5 h-5 text-accent flex-shrink-0" />
            </div>
            <label class="label" for="rescue-session">Scan session directory</label>
            <div class="flex flex-col sm:flex-row gap-2 mb-3">
              <input id="rescue-session" class="input flex-1 monospace" bind:value={sessionDir} oninput={invalidateInspection} placeholder="D:\Cases\relift-session" autocomplete="off" spellcheck="false" />
              <button type="button" class="btn-secondary" onclick={chooseSession}><Folder class="w-4 h-4" /> Browse…</button>
            </div>
            <label class="label" for="rescue-domain">Priority-domain mapfile</label>
            <div class="flex flex-col sm:flex-row gap-2">
              <input id="rescue-domain" class="input flex-1 monospace" bind:value={domainMapfile} oninput={invalidateInspection} placeholder="D:\Cases\photos-domain.map" autocomplete="off" spellcheck="false" />
              <button type="button" class="btn-secondary" onclick={chooseDomain}><Folder class="w-4 h-4" /> Browse…</button>
            </div>
            <p class="text-xs text-text-muted mt-2">The map must cover the exact session source size with contiguous runs. <code>+</code> selects ranges; <code>-</code> and <code>?</code> exclude them.</p>
            <button type="button" class="btn-secondary mt-3" onclick={inspectDomain} disabled={inspecting || !sessionDir.trim() || !domainMapfile.trim()}>
              {#if inspecting}<Loader2 class="w-4 h-4 animate-spin" />{:else}<FileText class="w-4 h-4" />{/if}
              {inspecting ? 'Inspecting…' : 'Load session and map summary'}
            </button>
            {#if inspectError}<p class="text-xs text-error mt-2" role="alert">{inspectError}</p>{/if}

            {#if domainInfo && infoMatchesCurrent}
              <dl class="grid gap-3 sm:grid-cols-2 text-xs mt-4 pt-4 border-t border-border">
                <div class="sm:col-span-2"><dt class="text-text-muted">Session source (read-only at start)</dt><dd class="text-text monospace break-all mt-1">{domainInfo.source_path}</dd></div>
                <div><dt class="text-text-muted">Source type</dt><dd class="text-text mt-1">{domainInfo.source_kind === 'raw_device' ? 'Raw device' : 'Image'}</dd></div>
                <div><dt class="text-text-muted">Session source size</dt><dd class="text-text mt-1">{domainInfo.source_size_human}</dd></div>
              </dl>
              {#if domainInfo.source_kind === 'raw_device' && !domainInfo.raw_identity_samples_in_domain}
                <div class="mt-3 p-3 rounded-lg bg-error-muted/30 border border-error/30 text-xs text-text" role="alert">
                  <strong>Backend limitation:</strong> this domain does not contain every normal raw-device identity sample. The command will refuse before source I/O rather than bypass the scan-session fingerprint check. Use a domain containing those ranges or scan/open a rescued image instead.
                </div>
              {:else if domainInfo.source_kind === 'raw_device'}
                <p class="text-xs text-success mt-3 flex items-start gap-2"><ShieldCheck class="w-4 h-4 flex-shrink-0" /> All normal raw identity samples are inside selected ranges, so full session revalidation can remain domain-confined.</p>
              {/if}
              <div class="mt-4">
                <RescueMapSummaryView
                  summary={domainInfo.map}
                  title="Domain selection before acquisition"
                  description="Good ranges are eligible for reading; bad and unknown ranges are excluded. Percentages describe map bytes, not file recovery or filesystem coverage."
                />
              </div>
            {/if}
          </section>

          <section class="card p-4" aria-labelledby="rescue-destination-heading">
            <h2 id="rescue-destination-heading" class="text-base font-medium text-text mb-1">2. Choose two new output files</h2>
            <p class="text-xs text-text-muted mb-4">The image and its output map are separate, mandatory paths. Existing files are never overwritten; parent folders must already exist on separate storage.</p>
            <label class="label" for="rescue-image-destination">New rescue image</label>
            <div class="flex flex-col sm:flex-row gap-2 mb-3">
              <input id="rescue-image-destination" class="input flex-1 monospace" bind:value={destination} oninput={editConfiguration} placeholder="E:\Rescue\priority.img" autocomplete="off" spellcheck="false" />
              <button type="button" class="btn-secondary" onclick={() => chooseDestination(false)}><Folder class="w-4 h-4" /> Browse…</button>
            </div>
            <label class="label" for="rescue-map-destination">New output mapfile</label>
            <div class="flex flex-col sm:flex-row gap-2">
              <input id="rescue-map-destination" class="input flex-1 monospace" bind:value={mapDestination} oninput={editConfiguration} placeholder="E:\Rescue\priority-output.map" autocomplete="off" spellcheck="false" />
              <button type="button" class="btn-secondary" onclick={() => chooseDestination(true)}><Folder class="w-4 h-4" /> Browse…</button>
            </div>
            <p class="mt-3 text-xs text-text-muted flex items-start gap-2"><ShieldCheck class="w-4 h-4 text-success flex-shrink-0" /> Create-new behavior is enforced again by the native backend with anchored file handles. No resume option is presented.</p>
          </section>
        </fieldset>

        <aside class="min-w-0">
          <div class="card p-4 lg:sticky lg:top-4">
            <h2 class="text-sm font-medium text-text mb-3">Rescue plan</h2>
            <dl class="space-y-3 text-xs">
              <div><dt class="text-text-muted">Session</dt><dd class="text-text monospace break-all mt-1">{sessionDir || 'Not selected'}</dd></div>
              <div><dt class="text-text-muted">Source</dt><dd class="text-text monospace break-all mt-1">{sourcePath || 'Load session to identify'}</dd></div>
              <div><dt class="text-text-muted">Domain</dt><dd class="text-text monospace break-all mt-1">{domainMapfile || 'Not selected'}</dd></div>
              <div><dt class="text-text-muted">New image</dt><dd class="text-text monospace break-all mt-1">{destination || 'Not selected'}</dd></div>
              <div><dt class="text-text-muted">New output map</dt><dd class="text-text monospace break-all mt-1">{mapDestination || 'Not selected'}</dd></div>
              <div class="pt-3 border-t border-border"><dt class="text-text-muted">Mode</dt><dd class="text-text mt-1">Create new; no resume</dd></div>
            </dl>
            <p class="text-xs text-text-muted mt-4 pt-4 border-t border-border flex items-start gap-2"><Info class="w-4 h-4 flex-shrink-0" /> No source is opened and nothing is written until the immutable review is confirmed.</p>
            <button type="submit" class="btn-primary w-full mt-4" disabled={!canReview || showReview}>Review rescue plan <ChevronRight class="w-4 h-4" /></button>
          </div>
        </aside>
      </form>

      {#if phase === 'running'}
        <section class="card p-4" aria-live="polite" aria-labelledby="rescue-progress-heading">
          <div class="flex items-center justify-between gap-3 mb-3">
            <h2 id="rescue-progress-heading" class="text-base font-medium text-text flex items-center gap-2"><Loader2 class="w-5 h-5 animate-spin text-accent" /> {cancellationRequested ? 'Cancellation requested' : `${phaseLabel(progress.phase)} phase${progress.phase === 'retry' ? ` (pass ${progress.pass})` : ''}`}</h2>
            <span class="text-sm text-text-muted monospace">{progressPercent}% of selected-domain phase bytes</span>
          </div>
          <div class="progress-bar mb-3" role="progressbar" aria-label="Current rescue phase progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow={progressPercent}>
            <div class="progress-fill" style={`width: ${progressPercent}%`}></div>
          </div>
          <dl class="grid grid-cols-2 sm:grid-cols-4 gap-3 text-sm">
            <div><dt class="text-text-muted text-xs">Phase bytes</dt><dd class="monospace text-text">{formatRescueBytes(progress.bytes)}</dd></div>
            <div><dt class="text-text-muted text-xs">Selected domain</dt><dd class="monospace text-text">{formatRescueBytes(progress.total)}</dd></div>
            <div><dt class="text-text-muted text-xs">Source size</dt><dd class="monospace text-text">{formatRescueBytes(progress.source_bytes)}</dd></div>
            <div><dt class="text-text-muted text-xs">Phase elapsed</dt><dd class="monospace text-text">{formatDuration(progress.elapsed_seconds)}</dd></div>
          </dl>
          <p class="text-xs text-text-muted mt-3">Progress is per phase and uses selected-domain bytes as its denominator. It is not a measure of complete source or file recovery. Excluded ranges are not read.</p>
          {#if cancelError}<p class="text-xs text-error mt-2" role="alert">{cancelError}</p>{/if}
          <div class="flex justify-end mt-4"><button type="button" class="btn-danger" onclick={cancelRescue} disabled={cancellationRequested}><StopCircle class="w-4 h-4" /> {cancellationRequested ? 'Waiting for a block boundary…' : 'Cancel rescue'}</button></div>
        </section>
      {/if}

      {#if phase === 'cancelled'}
        <section class="card p-4 border-warning/40 bg-warning-muted/20" role="status">
          <h2 class="text-base font-medium text-warning flex items-center gap-2"><StopCircle class="w-5 h-5" /> Rescue cancelled</h2>
          <p class="text-sm text-text mt-2">The new image and map may be incomplete. Their bytes are not automatically good evidence.</p>
          <p class="text-xs text-text-muted mt-2">Native resume is not supported by this desktop workflow. Choose new image and map paths before trying again; existing files are not overwritten.</p>
          <div class="flex flex-wrap gap-2 mt-4"><button type="button" class="btn-primary" onclick={startAnother}>Choose new outputs</button><button type="button" class="btn-secondary" onclick={() => goto('/image')}>Back to imaging</button></div>
        </section>
      {/if}

      {#if phase === 'error'}
        <section class="card p-4 border-error/40 bg-error-muted/20" role="alert">
          <h2 class="text-base font-medium text-error flex items-center gap-2"><XCircle class="w-5 h-5" /> Rescue did not complete</h2>
          <p class="text-sm text-text-muted break-words mt-2">{errorMessage}</p>
          <p class="text-xs text-text-muted mt-3">The backend enforces source verification, destination separation, and create-new outputs. If partial new files remain, do not treat them as resumed or verified; choose new paths.</p>
          <button type="button" class="btn-secondary mt-4" onclick={editConfiguration}>Edit rescue plan</button>
        </section>
      {/if}

      {#if phase === 'complete' && result}
        <section class="card overflow-hidden" aria-labelledby="rescue-result-heading">
          <div class={result.bad_bytes > 0 || result.unknown_bytes > 0 ? 'p-4 border-b border-warning/30 bg-warning-muted/20' : 'p-4 border-b border-success/30 bg-success-muted/20'}>
            <h2 id="rescue-result-heading" class={result.bad_bytes > 0 || result.unknown_bytes > 0 ? 'text-base font-medium text-warning flex items-center gap-2' : 'text-base font-medium text-success flex items-center gap-2'}>
              {#if result.bad_bytes > 0 || result.unknown_bytes > 0}<AlertTriangle class="w-5 h-5" />{:else}<CheckCircle class="w-5 h-5" />{/if}
              Priority-domain image created; inspect map accounting
            </h2>
            <code class="block text-xs text-text break-all mt-2">{result.path}</code>
            <code class="block text-xs text-text-muted break-all mt-1">Output map: {result.mapfile_path}</code>
          </div>
          <div class="p-4 space-y-4">
            <dl class="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
              <div class="p-3 rounded-lg bg-bg"><dt class="text-text-muted">Source bytes</dt><dd class="text-text monospace mt-1">{result.bytes_human}</dd></div>
              <div class="p-3 rounded-lg bg-bg"><dt class="text-text-muted">Selected domain</dt><dd class="text-text monospace mt-1">{result.domain_bytes_human}</dd><dd class="text-text-muted mt-1">{formatRescuePercent(rescueMapPercent(result.domain_bytes, result.bytes))}</dd></div>
              <div class="p-3 rounded-lg bg-bg"><dt class="text-text-muted">Good</dt><dd class="text-text monospace mt-1">{result.good_bytes_human}</dd></div>
              <div class="p-3 rounded-lg bg-bg"><dt class="text-text-muted">Bad</dt><dd class="text-text monospace mt-1">{result.bad_bytes_human}</dd></div>
              <div class="p-3 rounded-lg bg-bg"><dt class="text-text-muted">Unknown</dt><dd class="text-text monospace mt-1">{result.unknown_bytes_human}</dd></div>
            </dl>
            <p class="text-xs text-text-muted">Excluded: <strong>{result.excluded_bytes_human}</strong>. Excluded bytes are included in unknown map accounting and were not read. Selected-domain size is not a claim that all selected bytes became good.</p>
            {#each result.warnings as warning}<p class="text-xs text-warning flex items-start gap-2" role="status"><AlertTriangle class="w-4 h-4 flex-shrink-0" /> {warning}</p>{/each}
            <RescueMapSummaryView summary={result.map} title="Output map after acquisition" description="Good, bad, and unknown percentages describe source-sized output-map bytes. Unknown includes excluded and unfinished ranges; this is not file-recovery coverage." />
            <div>
              <h3 class="text-sm font-medium text-text mb-2">Native phases</h3>
              <ul class="grid gap-2 sm:grid-cols-2 lg:grid-cols-3 text-xs">
                {#each result.phases as item}<li class="p-2 rounded bg-bg flex justify-between gap-2"><span class="text-text">{phaseLabel(item.phase)}{item.phase === 'retry' ? ` · pass ${item.pass}` : ''}</span><span class="text-text-muted monospace">{formatRescueBytes(item.bytes)} · {formatDuration(item.elapsed_seconds)}</span></li>{/each}
              </ul>
            </div>
            <div class="flex flex-wrap justify-end gap-2"><button type="button" class="btn-secondary" onclick={() => goto('/image')}>Back to imaging</button><button type="button" class="btn-primary" onclick={startAnother}>Create another rescue</button></div>
          </div>
        </section>
      {/if}
    </div>
  </main>
</div>

{#if showReview && reviewedPlan}
  <div class="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm p-4 flex items-center justify-center">
    <div class="card-elevated w-full max-w-3xl max-h-full overflow-auto scrollbar-thin" role="dialog" aria-modal="true" aria-labelledby="review-rescue-heading">
      <div class="p-5 border-b border-border">
        <h2 id="review-rescue-heading" class="text-lg font-semibold text-text">Review before source I/O and writing</h2>
        <p class="text-sm text-text-muted mt-1">No rescue command has run yet. This exact snapshot will be used; editing any path requires a new review.</p>
      </div>
      <div class="p-5 space-y-4">
        <dl class="grid gap-3 sm:grid-cols-2 text-xs">
          <div class="sm:col-span-2"><dt class="text-text-muted">Scan session</dt><dd class="monospace text-text break-all mt-1">{reviewedPlan.session_dir}</dd></div>
          <div class="sm:col-span-2"><dt class="text-text-muted">Read-only source recorded by session</dt><dd class="monospace text-text break-all mt-1">{reviewedPlan.source}</dd></div>
          <div><dt class="text-text-muted">Source type</dt><dd class="text-text mt-1">{reviewedPlan.source_kind === 'raw_device' ? 'Physical raw device' : 'Image file'}</dd></div>
          <div><dt class="text-text-muted">Operation</dt><dd class="text-text mt-1">Create new image and map; no resume</dd></div>
          <div class="sm:col-span-2"><dt class="text-text-muted">Input priority-domain map</dt><dd class="monospace text-text break-all mt-1">{reviewedPlan.domain_mapfile}</dd></div>
          <div class="sm:col-span-2"><dt class="text-text-muted">New rescue image</dt><dd class="monospace text-text break-all mt-1">{reviewedPlan.dest}</dd></div>
          <div class="sm:col-span-2"><dt class="text-text-muted">New output mapfile</dt><dd class="monospace text-text break-all mt-1">{reviewedPlan.mapfile}</dd></div>
        </dl>
        {#if domainInfo}<RescueMapSummaryView summary={domainInfo.map} title="Reviewed domain map" description="Good ranges are selected for reading; bad and unknown ranges are excluded. These are map-byte percentages, not recovery coverage." />{/if}
        <div class="p-3 rounded-lg bg-bg border border-border text-xs text-text-muted">
          <strong class="text-text">Accounting reminder:</strong> excluded output remains zero-filled and unknown. The output image is partial whenever selected or excluded ranges are not good; no source-fidelity verification or resume is claimed.
        </div>
        {#if reviewedPlan.source_kind === 'raw_device'}
          <label class="flex items-start gap-3 p-3 rounded-lg bg-error-muted/30 border border-error/30 cursor-pointer">
            <input type="checkbox" bind:checked={rawDeviceConfirmed} class="w-4 h-4 accent-accent mt-0.5" />
            <span class="text-xs text-text">I confirm <code class="break-all">{reviewedPlan.source}</code> is the exact physical device recorded by this session and authorize opening it <strong>read-only</strong>. I have stopped using it.</span>
          </label>
        {/if}
        <label class="flex items-start gap-3 p-3 rounded-lg bg-accent-muted/30 border border-accent/30 cursor-pointer">
          <input type="checkbox" bind:checked={writeConfirmed} class="w-4 h-4 accent-accent mt-0.5" />
          <span class="text-xs text-text">I reviewed the exact session, domain, and both new output paths. The outputs are on a <strong>different physical volume</strong> from the source and its backing storage. I authorize this create-new rescue and understand that existing files are refused and partial outputs cannot be resumed here.</span>
        </label>
        {#if errorMessage}<p class="text-xs text-error" role="alert">{errorMessage}</p>{/if}
      </div>
      <div class="p-4 border-t border-border flex justify-end gap-2">
        <button type="button" class="btn-secondary" onclick={closeReview}>Back to edit</button>
        <button type="button" class="btn-primary" onclick={confirmAndStart} disabled={reviewStartDisabled}><HardDriveDownload class="w-4 h-4" /> Confirm and start rescue</button>
      </div>
    </div>
  </div>
{/if}
