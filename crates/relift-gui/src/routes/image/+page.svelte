<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import { invoke } from '@tauri-apps/api/core';
  import { listen } from '@tauri-apps/api/event';
  import { open, save } from '@tauri-apps/plugin-dialog';
  import {
    AlertTriangle,
    ArrowLeft,
    CheckCircle,
    ChevronRight,
    Database,
    FileText,
    Folder,
    HardDrive,
    HardDriveDownload,
    Info,
    Loader2,
    RefreshCw,
    ShieldCheck,
    StopCircle,
    Usb,
    XCircle
  } from '@lucide/svelte';
  import {
    imageCommandOptions,
    imagingRequestMatches,
    snapshotImagingRequest,
    type ImageCommandOptions,
    type ImagingRequestInput,
    type ImagingRequestSnapshot,
    type ImagingSourceKind
  } from '../../lib/imaging-plan';

  interface DeviceInfo {
    path: string;
    kind: string;
    label?: string;
    filesystem?: string;
    size?: number;
    size_human: string;
    accessible: boolean;
    access_probed: boolean;
    note?: string;
  }

  interface ImageProgress {
    phase: string;
    done: number;
    total: number;
    percent: number;
  }

  interface ImageResult {
    path: string;
    bytes: number;
    bytes_human: string;
    sha256: string;
    verified: boolean;
    verification: 'verified' | 'not_requested';
    resumed: boolean;
    manifest_path: string | null;
    elapsed_seconds: number;
    bad_bytes: number;
    bad_bytes_human: string;
    bad_runs: number;
    recovered_bytes: number;
    recovered_bytes_human: string;
    mapfile_path: string | null;
  }

  type WorkflowPhase = 'setup' | 'running' | 'complete' | 'cancelled' | 'error';

  let sourceKind = $state<ImagingSourceKind>('image');
  let imageSource = $state('');
  let rawSource = $state('');
  let destination = $state('');
  let verify = $state(true);
  let resume = $state(false);
  let devices = $state<DeviceInfo[]>([]);
  let loadingDevices = $state(false);
  let deviceError = $state('');

  let phase = $state<WorkflowPhase>('setup');
  let progress = $state<ImageProgress>({ phase: 'image', done: 0, total: 0, percent: 0 });
  let result = $state<ImageResult | null>(null);
  let errorMessage = $state('');
  let cancelError = $state('');
  let cancelling = $state(false);
  let startedAt = 0;
  let elapsedSeconds = $state(0);
  let unlistenProgress: (() => void) | null = null;

  let reviewedPlan = $state<ImagingRequestSnapshot | null>(null);
  let showReview = $state(false);
  let destinationConfirmed = $state(false);
  let rawDeviceConfirmed = $state(false);

  let sourcePath = $derived(sourceKind === 'image' ? imageSource.trim() : rawSource.trim());
  let canReview = $derived(sourcePath.length > 0 && destination.trim().length > 0 && phase !== 'running');
  let progressPercent = $derived(Math.max(0, Math.min(100, progress.percent)));
  let reviewStartDisabled = $derived(
    !destinationConfirmed || (reviewedPlan?.source_kind === 'raw' && !rawDeviceConfirmed)
  );

  function currentRequest(): ImagingRequestInput {
    return {
      source: sourcePath,
      dest: destination,
      source_kind: sourceKind,
      verify,
      resume
    };
  }

  function editConfiguration() {
    if (phase !== 'running' && phase !== 'setup') {
      phase = 'setup';
      result = null;
      errorMessage = '';
      cancelError = '';
    }
  }

  function setSourceKind(kind: ImagingSourceKind) {
    if (phase === 'running') return;
    editConfiguration();
    sourceKind = kind;
  }

  function deviceIcon(kind: string) {
    if (kind.includes('usb') || kind.includes('removable')) return Usb;
    if (kind.includes('image')) return Database;
    return HardDrive;
  }

  async function loadDevices() {
    loadingDevices = true;
    deviceError = '';
    try {
      devices = await invoke<DeviceInfo[]>('list_devices_cmd');
    } catch (error) {
      deviceError = `Could not enumerate devices: ${String(error)}`;
    } finally {
      loadingDevices = false;
    }
  }

  async function chooseImageSource() {
    try {
      const selected = await open({
        title: 'Open a source disk image (read-only)',
        multiple: false,
        directory: false,
        filters: [
          { name: 'Raw disk images', extensions: ['img', 'dd', 'raw'] },
          { name: 'All files', extensions: ['*'] }
        ]
      });
      if (selected) {
        editConfiguration();
        imageSource = Array.isArray(selected) ? selected[0] : selected;
      }
    } catch (error) {
      errorMessage = `Source selection failed: ${String(error)}`;
    }
  }

  async function chooseDestination() {
    try {
      const selected = await save({
        title: resume ? 'Choose the original image destination to resume' : 'Choose a new destination image',
        defaultPath: destination || 'relift-image.img',
        filters: [
          { name: 'Raw disk images', extensions: ['img', 'dd', 'raw'] },
          { name: 'All files', extensions: ['*'] }
        ]
      });
      if (selected) {
        editConfiguration();
        destination = selected;
      }
    } catch (error) {
      errorMessage = `Destination selection failed: ${String(error)}`;
    }
  }

  function openReview() {
    errorMessage = '';
    try {
      reviewedPlan = snapshotImagingRequest(currentRequest());
      destinationConfirmed = false;
      rawDeviceConfirmed = false;
      showReview = true;
    } catch (error) {
      errorMessage = String(error);
    }
  }

  function closeReview() {
    showReview = false;
    reviewedPlan = null;
    destinationConfirmed = false;
    rawDeviceConfirmed = false;
  }

  async function confirmAndStart() {
    if (!reviewedPlan || phase === 'running') return;
    if (!imagingRequestMatches(reviewedPlan, currentRequest())) {
      closeReview();
      errorMessage = 'The imaging plan changed. Review the updated source and destination again.';
      return;
    }

    let options: ImageCommandOptions;
    try {
      options = imageCommandOptions(reviewedPlan, {
        destination: destinationConfirmed,
        rawDevice: rawDeviceConfirmed
      });
    } catch (error) {
      errorMessage = String(error);
      return;
    }

    closeReview();
    await startImaging(options);
  }

  async function startImaging(options: ImageCommandOptions) {
    phase = 'running';
    result = null;
    errorMessage = '';
    cancelError = '';
    cancelling = false;
    progress = { phase: 'image', done: 0, total: 0, percent: 0 };
    elapsedSeconds = 0;
    startedAt = Date.now();

    try {
      // Subscribe before invocation so the initial checkpoint/progress event is
      // not lost. No write command is sent if listener setup fails.
      unlistenProgress = await listen<ImageProgress>('image-progress', (event) => {
        progress = event.payload;
      });
      const summary = await invoke<ImageResult>('create_image_cmd', { options });
      result = summary;
      progress = { phase: 'done', done: summary.bytes, total: summary.bytes, percent: 100 };
      phase = 'complete';
    } catch (error) {
      const message = String(error);
      if (cancelling && message.startsWith('imaging cancelled')) {
        phase = 'cancelled';
        errorMessage = '';
      } else {
        phase = 'error';
        errorMessage = message;
      }
    } finally {
      cancelling = false;
      unlistenProgress?.();
      unlistenProgress = null;
    }
  }

  async function cancelImaging() {
    if (phase !== 'running' || cancelling || progressPercent >= 100) return;
    const approved = confirm(
      'Cancel imaging at the next copy-block cancellation check?\n\n' +
      'When the cancellation is observed, Relift retains the partial image and checkpoint map for resume with the same source and destination.'
    );
    if (!approved) return;

    cancelling = true;
    cancelError = '';
    try {
      await invoke('cancel_image_cmd');
    } catch (error) {
      cancelling = false;
      cancelError = `Cancellation request failed: ${String(error)}`;
    }
  }

  function prepareResume() {
    phase = 'setup';
    resume = true;
    result = null;
    errorMessage = '';
    cancelError = '';
  }

  function startAnother() {
    phase = 'setup';
    destination = '';
    resume = false;
    result = null;
    errorMessage = '';
    cancelError = '';
    progress = { phase: 'image', done: 0, total: 0, percent: 0 };
    elapsedSeconds = 0;
  }

  function formatBytes(bytes: number): string {
    if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
    const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    return `${(bytes / Math.pow(1024, index)).toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
  }

  function formatDuration(seconds: number): string {
    const whole = Math.max(0, Math.floor(seconds));
    const hours = Math.floor(whole / 3600);
    const minutes = Math.floor((whole % 3600) / 60);
    const secs = whole % 60;
    if (hours) return `${hours}h ${minutes}m ${secs}s`;
    if (minutes) return `${minutes}m ${secs}s`;
    return `${secs}s`;
  }

  function handleKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape' && showReview) closeReview();
  }

  onMount(() => {
    void loadDevices();
    const interval = setInterval(() => {
      if (phase === 'running') elapsedSeconds = (Date.now() - startedAt) / 1000;
    }, 1000);
    return () => clearInterval(interval);
  });

  onDestroy(() => {
    unlistenProgress?.();
  });
</script>

<svelte:window onkeydown={handleKeydown} />

<div class="min-h-screen flex flex-col bg-bg">
  <header class="border-b border-border px-4 py-3 flex items-center justify-between gap-3">
    <div class="flex items-center gap-3 min-w-0">
      <button
        class="btn-ghost p-2 flex-shrink-0"
        onclick={() => goto('/')}
        aria-label="Back to source selection"
        disabled={phase === 'running' || showReview}
      >
        <ArrowLeft class="w-5 h-5" />
      </button>
      <img src="/brand/relift-mark.svg" alt="" class="w-9 h-9 rounded-xl flex-shrink-0" />
      <div class="min-w-0">
        <h1 class="text-lg font-semibold text-text">Create disk image</h1>
        <p class="text-xs text-text-muted truncate">Preserve the source; scan the copy</p>
      </div>
    </div>
    <div class="flex items-center gap-2">
      {#if phase !== 'running'}
        <a href="/rescue" class="btn-secondary text-xs" title="Rescue selected priority-domain ranges from a scan session">
          Priority-domain rescue
        </a>
      {/if}
      <span class="badge badge-unverified hidden sm:inline-flex">Standard imaging</span>
    </div>
  </header>

  <main class="flex-1 overflow-auto p-4 lg:p-6">
    <div class="max-w-6xl mx-auto space-y-4">
      <div class="p-4 rounded-lg bg-warning-muted border border-warning/30 flex items-start gap-3">
        <Info class="w-5 h-5 text-warning flex-shrink-0 mt-0.5" />
        <div class="text-sm text-text">
          <strong>Protect the source.</strong> Stop using it and choose an output on a
          <strong>different physical volume</strong>. Never place the image, partial file,
          checkpoint, or manifest on the evidence device. This workflow creates a raw copy;
          it is not a damaged-drive rescue or repair workflow.
        </div>
      </div>

      <form onsubmit={(event) => { event.preventDefault(); openReview(); }} class="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <fieldset disabled={phase === 'running' || showReview} class="min-w-0 space-y-4 border-0 p-0 m-0">
          <section class="card p-4" aria-labelledby="image-source-heading">
            <div class="flex items-start justify-between gap-3 mb-4">
              <div>
                <h2 id="image-source-heading" class="text-base font-medium text-text">1. Select the source</h2>
                <p class="text-xs text-text-muted mt-1">The selected source is opened strictly read-only only after review.</p>
              </div>
              <HardDriveDownload class="w-5 h-5 text-accent flex-shrink-0" />
            </div>

            <div class="grid grid-cols-2 gap-2 p-1 rounded-lg bg-bg border border-border mb-4" role="group" aria-label="Source type">
              <button
                type="button"
                class="btn-ghost rounded-md"
                class:bg-surface-hover={sourceKind === 'image'}
                class:text-accent={sourceKind === 'image'}
                aria-pressed={sourceKind === 'image'}
                onclick={() => setSourceKind('image')}
              >
                <Database class="w-4 h-4" /> Disk image
              </button>
              <button
                type="button"
                class="btn-ghost rounded-md"
                class:bg-surface-hover={sourceKind === 'raw'}
                class:text-accent={sourceKind === 'raw'}
                aria-pressed={sourceKind === 'raw'}
                onclick={() => setSourceKind('raw')}
              >
                <HardDrive class="w-4 h-4" /> Raw device
              </button>
            </div>

            {#if sourceKind === 'image'}
              <label class="label" for="image-source">Existing source image</label>
              <div class="flex flex-col sm:flex-row gap-2">
                <input
                  id="image-source"
                  class="input flex-1 monospace"
                  bind:value={imageSource}
                  oninput={editConfiguration}
                  placeholder="C:\Evidence\source.img"
                  autocomplete="off"
                  spellcheck="false"
                />
                <button type="button" class="btn-secondary" onclick={chooseImageSource}>
                  <Folder class="w-4 h-4" /> Browse…
                </button>
              </div>
              <p class="text-xs text-text-muted mt-2">Raw images are supported directly. Experimental readable containers are copied to raw; quarantined or unsupported formats must be converted first.</p>
            {:else}
              <div class="p-3 rounded-lg bg-error-muted/40 border border-error/25 mb-3 flex items-start gap-2">
                <AlertTriangle class="w-4 h-4 text-warning flex-shrink-0 mt-0.5" />
                <p class="text-xs text-text">
                  Physical devices require a separate exact-path confirmation in the review step.
                  Device enumeration is metadata-only and does not open the device.
                </p>
              </div>

              <label class="label" for="raw-image-source">Exact physical disk or volume path</label>
              <input
                id="raw-image-source"
                class="input monospace mb-3"
                bind:value={rawSource}
                oninput={editConfiguration}
                placeholder="/dev/sdb or \\.\PhysicalDrive1"
                autocomplete="off"
                spellcheck="false"
              />

              <div class="flex items-center justify-between mb-2">
                <span class="text-xs font-medium text-text-muted">Detected devices (not opened)</span>
                <button type="button" class="btn-ghost text-xs" onclick={loadDevices} disabled={loadingDevices}>
                  <RefreshCw class={loadingDevices ? 'w-3.5 h-3.5 animate-spin' : 'w-3.5 h-3.5'} /> Refresh
                </button>
              </div>
              {#if deviceError}
                <p class="text-xs text-error mb-2" role="alert">{deviceError}</p>
              {/if}
              <div class="grid gap-2 sm:grid-cols-2 max-h-64 overflow-auto scrollbar-thin">
                {#each devices as device}
                  {@const DeviceIcon = deviceIcon(device.kind)}
                  <button
                    type="button"
                    class="p-3 rounded-lg border border-border bg-bg text-left transition-colors hover:bg-surface-hover"
                    class:ring-2={rawSource === device.path}
                    class:ring-accent={rawSource === device.path}
                    aria-pressed={rawSource === device.path}
                    disabled={!device.accessible && device.access_probed}
                    onclick={() => { editConfiguration(); rawSource = device.path; }}
                  >
                    <span class="flex items-start gap-2">
                      <DeviceIcon class="w-4 h-4 text-text-muted flex-shrink-0 mt-0.5" />
                      <span class="min-w-0">
                        <span class="block text-sm text-text truncate monospace">{device.path}</span>
                        <span class="block text-xs text-text-muted mt-1">
                          {device.kind.toUpperCase()} · {device.size_human}
                          {#if device.label} · {device.label}{/if}
                        </span>
                        <span class="block text-xs text-text-subtle mt-1">
                          {device.access_probed ? (device.accessible ? 'Accessible' : 'Unavailable') : 'Access not probed'}
                        </span>
                      </span>
                    </span>
                  </button>
                {:else}
                  <p class="text-xs text-text-muted p-3 border border-dashed border-border rounded-lg sm:col-span-2">
                    {loadingDevices ? 'Enumerating devices…' : 'No devices reported. Enter an exact path above.'}
                  </p>
                {/each}
              </div>
            {/if}
          </section>

          <section class="card p-4" aria-labelledby="image-destination-heading">
            <h2 id="image-destination-heading" class="text-base font-medium text-text mb-1">2. Choose the destination image</h2>
            <p class="text-xs text-text-muted mb-4">Relift creates a new raw image and a SHA-256 sidecar manifest. Existing outputs are never overwritten.</p>
            <label class="label" for="image-destination">New image path on a different physical volume</label>
            <div class="flex flex-col sm:flex-row gap-2">
              <input
                id="image-destination"
                class="input flex-1 monospace"
                bind:value={destination}
                oninput={editConfiguration}
                placeholder="D:\Recovered\source-image.img"
                autocomplete="off"
                spellcheck="false"
              />
              <button type="button" class="btn-secondary" onclick={chooseDestination}>
                <Folder class="w-4 h-4" /> Browse…
              </button>
            </div>
            <p class="text-xs text-text-muted mt-2">
              For resume, enter the <strong>original destination path</strong>, not the <code>.partial</code> path.
            </p>
          </section>

          <section class="card p-4" aria-labelledby="image-options-heading">
            <h2 id="image-options-heading" class="text-base font-medium text-text mb-3">3. Imaging options</h2>
            <div class="space-y-3">
              <label class="flex items-start gap-3 p-3 rounded-lg bg-bg border border-border cursor-pointer">
                <input type="checkbox" bind:checked={verify} onchange={editConfiguration} class="w-4 h-4 accent-accent mt-0.5" />
                <span>
                  <span class="block text-sm font-medium text-text">Verify the finished image</span>
                  <span class="block text-xs text-text-muted mt-1">Re-read the destination and compare its SHA-256 with the copy stream. Recommended; adds a full destination read.</span>
                </span>
              </label>
              <label class="flex items-start gap-3 p-3 rounded-lg bg-bg border border-border cursor-pointer">
                <input type="checkbox" bind:checked={resume} onchange={editConfiguration} class="w-4 h-4 accent-accent mt-0.5" />
                <span>
                  <span class="block text-sm font-medium text-text">Resume an interrupted image</span>
                  <span class="block text-xs text-text-muted mt-1">Continue from the durable checkpoint instead of creating new outputs. Leave off for a new image.</span>
                </span>
              </label>
            </div>

            {#if resume}
              <div class="mt-3 p-3 rounded-lg bg-accent-muted/40 border border-accent/25 text-xs text-text">
                <strong>Matching files are mandatory:</strong>
                <code class="block mt-2 break-all text-text-muted">{destination || '<destination>'}.partial</code>
                <code class="block mt-1 break-all text-text-muted">{destination || '<destination>'}.relift-map.jsonl</code>
                <p class="mt-2 text-text-muted">Both must belong to this exact source and original destination. Relift validates source identity, size, checkpoint hashes, and map contents before continuing. Do not rename, mix, or reuse files from another acquisition.</p>
              </div>
            {:else}
              <p class="mt-3 text-xs text-text-muted flex items-start gap-2">
                <ShieldCheck class="w-4 h-4 text-success flex-shrink-0" />
                Create-new mode refuses an existing image, manifest, partial image, or checkpoint map. An interruption leaves resumable files for a later reviewed resume.
              </p>
            {/if}
          </section>
        </fieldset>

        <aside class="min-w-0">
          <div class="card p-4 lg:sticky lg:top-4">
            <h2 class="text-sm font-medium text-text mb-3">Acquisition summary</h2>
            <dl class="space-y-3 text-xs">
              <div>
                <dt class="text-text-muted">Source</dt>
                <dd class="text-text monospace break-all mt-1">{sourcePath || 'Not selected'}</dd>
              </div>
              <div>
                <dt class="text-text-muted">Destination</dt>
                <dd class="text-text monospace break-all mt-1">{destination || 'Not selected'}</dd>
              </div>
              <div class="grid grid-cols-2 gap-3 pt-3 border-t border-border">
                <div>
                  <dt class="text-text-muted">Mode</dt>
                  <dd class="text-text mt-1">{resume ? 'Resume checkpoint' : 'Create new'}</dd>
                </div>
                <div>
                  <dt class="text-text-muted">Verification</dt>
                  <dd class="text-text mt-1">{verify ? 'SHA-256 re-read' : 'Not requested'}</dd>
                </div>
              </div>
            </dl>
            <div class="mt-4 pt-4 border-t border-border text-xs text-text-muted space-y-2">
              <p class="flex items-start gap-2"><FileText class="w-4 h-4 flex-shrink-0" /> Manifest: <code class="break-all">{destination ? `${destination}.relift.json` : 'destination + .relift.json'}</code></p>
              <p class="flex items-start gap-2"><Info class="w-4 h-4 flex-shrink-0" /> Nothing is written until the next review is explicitly confirmed.</p>
            </div>
            <button type="submit" class="btn-primary w-full mt-4" disabled={!canReview || showReview}>
              Review imaging plan <ChevronRight class="w-4 h-4" />
            </button>
          </div>
        </aside>
      </form>

      {#if phase === 'running'}
        <section class="card p-4" aria-live="polite" aria-labelledby="imaging-progress-heading">
          <div class="flex items-center justify-between gap-3 mb-3">
            <h2 id="imaging-progress-heading" class="text-base font-medium text-text flex items-center gap-2">
              <Loader2 class="w-4 h-4 animate-spin text-accent" />
              {cancelling ? 'Cancellation requested' : progressPercent >= 100 ? 'Finalizing image' : 'Copying source read-only'}
            </h2>
            <span class="text-sm text-text-muted monospace">{progressPercent}%</span>
          </div>
          <div
            class="progress-bar mb-3"
            role="progressbar"
            aria-label="Image copy progress"
            aria-valuemin="0"
            aria-valuemax="100"
            aria-valuenow={progressPercent}
          >
            <div class="progress-fill" style="width: {progressPercent}%"></div>
          </div>
          <div class="grid grid-cols-2 sm:grid-cols-3 gap-3 text-sm">
            <div><span class="block text-text-muted text-xs">Copied</span><span class="monospace text-text">{formatBytes(progress.done)}</span></div>
            <div><span class="block text-text-muted text-xs">Source size</span><span class="monospace text-text">{progress.total ? formatBytes(progress.total) : 'Probing…'}</span></div>
            <div><span class="block text-text-muted text-xs">Elapsed</span><span class="monospace text-text">{formatDuration(elapsedSeconds)}</span></div>
          </div>
          <p class="text-xs text-text-muted mt-3">
            {progressPercent >= 100
              ? (verify ? 'Copy complete. Re-reading for verification and publishing the manifest can take additional time.' : 'Copy complete. Publishing the image and manifest can take additional time.')
              : 'Progress covers byte copying; verification and manifest publication follow.'}
          </p>
          {#if cancelError}<p class="text-xs text-error mt-2" role="alert">{cancelError}</p>{/if}
          <div class="flex justify-end mt-4">
            <button type="button" class="btn-danger" onclick={cancelImaging} disabled={cancelling}>
              <StopCircle class="w-4 h-4" /> {cancelling ? 'Waiting for a safe checkpoint…' : 'Cancel and keep checkpoint'}
            </button>
          </div>
        </section>
      {/if}

      {#if phase === 'cancelled'}
        <section class="card p-4 border-warning/40 bg-warning-muted/20" role="status">
          <h2 class="text-base font-medium text-warning flex items-center gap-2"><StopCircle class="w-5 h-5" /> Imaging cancelled</h2>
          <p class="text-sm text-text mt-2">The partial image and durable checkpoint map were retained at {formatBytes(progress.done)} copied.</p>
          <p class="text-xs text-text-muted mt-2">Resume only with the same source and original destination. The next write requires review again.</p>
          <div class="flex flex-wrap gap-2 mt-4">
            <button type="button" class="btn-primary" onclick={prepareResume}>Review resume</button>
            <button type="button" class="btn-secondary" onclick={() => goto('/')}>Back to source selection</button>
          </div>
        </section>
      {/if}

      {#if phase === 'error'}
        <section class="card p-4 border-error/40 bg-error-muted/20" role="alert">
          <h2 class="text-base font-medium text-error flex items-center gap-2"><XCircle class="w-5 h-5" /> Imaging did not complete</h2>
          <p class="text-sm text-text-muted break-words mt-2">{errorMessage}</p>
          <p class="text-xs text-text-muted mt-3">Existing files were not intentionally overwritten. If a durable partial image and checkpoint remain, enable Resume and review the same plan; otherwise choose a new destination.</p>
          <button type="button" class="btn-secondary mt-4" onclick={editConfiguration}>Edit imaging plan</button>
        </section>
      {/if}

      {#if phase === 'complete' && result}
        <section class="card overflow-hidden" aria-labelledby="image-result-heading">
          <div class={result.bad_bytes > 0 ? 'p-4 border-b border-warning/30 bg-warning-muted/20' : 'p-4 border-b border-success/30 bg-success-muted/20'}>
            <h2 id="image-result-heading" class={result.bad_bytes > 0 ? 'text-base font-medium text-warning flex items-center gap-2' : 'text-base font-medium text-success flex items-center gap-2'}>
              {#if result.bad_bytes > 0}<AlertTriangle class="w-5 h-5" />{:else}<CheckCircle class="w-5 h-5" />{/if}
              {result.bad_bytes > 0 ? 'Image created with unreadable source ranges' : 'Image created successfully'}
            </h2>
            <code class="block text-xs text-text break-all mt-2">{result.path}</code>
          </div>

          <div class="p-4 grid gap-4 lg:grid-cols-2">
            <div class="space-y-3">
              <div class="flex items-start gap-3">
                {#if result.verified}<CheckCircle class="w-5 h-5 text-success flex-shrink-0" />{:else}<AlertTriangle class="w-5 h-5 text-warning flex-shrink-0" />{/if}
                <div>
                  <h3 class="text-sm font-medium text-text">Verification: {result.verified ? 'passed' : 'not requested'}</h3>
                  <p class="text-xs text-text-muted mt-1">
                    {result.verified
                      ? 'The finished destination was re-read and its SHA-256 matched the acquisition digest or durable checkpoint.'
                      : 'The digest was computed while copying, but the destination was not re-read for verification.'}
                  </p>
                </div>
              </div>
              <div class="flex items-start gap-3">
                {#if result.bad_bytes === 0}<CheckCircle class="w-5 h-5 text-success flex-shrink-0" />{:else}<AlertTriangle class="w-5 h-5 text-warning flex-shrink-0" />{/if}
                <div>
                  <h3 class="text-sm font-medium text-text">Unreadable source bytes: {result.bad_bytes_human}</h3>
                  <p class="text-xs text-text-muted mt-1">
                    {result.bad_bytes === 0
                      ? 'No bad-byte ranges remained after the imaging retries.'
                      : `${result.bad_runs} bad range(s) were zero-filled in the output. Verification does not make those ranges source-faithful.`}
                  </p>
                  {#if result.recovered_bytes > 0}<p class="text-xs text-success mt-1">{result.recovered_bytes_human} became readable during retry passes.</p>{/if}
                </div>
              </div>
              <div class="flex items-start gap-3">
                {#if result.manifest_path}<FileText class="w-5 h-5 text-success flex-shrink-0" />{:else}<AlertTriangle class="w-5 h-5 text-warning flex-shrink-0" />{/if}
                <div class="min-w-0">
                  <h3 class="text-sm font-medium text-text">Manifest: {result.manifest_path ? 'written' : 'not reported'}</h3>
                  {#if result.manifest_path}<code class="block text-xs text-text-muted break-all mt-1">{result.manifest_path}</code>{/if}
                  {#if result.mapfile_path}<code class="block text-xs text-text-muted break-all mt-1">Map: {result.mapfile_path}</code>{/if}
                </div>
              </div>
            </div>

            <dl class="grid grid-cols-2 gap-3 text-xs content-start">
              <div class="p-3 rounded-lg bg-bg"><dt class="text-text-muted">Image size</dt><dd class="text-text monospace mt-1">{result.bytes_human}</dd></div>
              <div class="p-3 rounded-lg bg-bg"><dt class="text-text-muted">Elapsed</dt><dd class="text-text monospace mt-1">{formatDuration(result.elapsed_seconds)}</dd></div>
              <div class="p-3 rounded-lg bg-bg"><dt class="text-text-muted">Acquisition</dt><dd class="text-text mt-1">{result.resumed ? 'Resumed' : 'New image'}</dd></div>
              <div class="p-3 rounded-lg bg-bg"><dt class="text-text-muted">Bad runs</dt><dd class="text-text monospace mt-1">{result.bad_runs}</dd></div>
              <div class="col-span-2 p-3 rounded-lg bg-bg min-w-0">
                <dt class="text-text-muted">Image SHA-256</dt>
                <dd class="text-text monospace break-all mt-1">{result.sha256}</dd>
              </div>
            </dl>
          </div>
          <div class="px-4 pb-4 flex flex-wrap justify-end gap-2">
            <button type="button" class="btn-secondary" onclick={() => goto('/')}>Back to source selection</button>
            <button type="button" class="btn-primary" onclick={startAnother}>Create another image</button>
          </div>
        </section>
      {/if}
    </div>
  </main>
</div>

{#if showReview && reviewedPlan}
  <div class="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm p-4 flex items-center justify-center">
    <div class="card-elevated w-full max-w-2xl max-h-full overflow-auto scrollbar-thin" role="dialog" aria-modal="true" aria-labelledby="review-image-heading">
      <div class="p-5 border-b border-border">
        <h2 id="review-image-heading" class="text-lg font-semibold text-text">Review before writing</h2>
        <p class="text-sm text-text-muted mt-1">No imaging command has run yet. Check every path and output before continuing.</p>
      </div>
      <div class="p-5 space-y-4">
        <dl class="grid gap-3 sm:grid-cols-2 text-xs">
          <div class="sm:col-span-2"><dt class="text-text-muted">Read-only source</dt><dd class="monospace text-text break-all mt-1">{reviewedPlan.source}</dd></div>
          <div class="sm:col-span-2"><dt class="text-text-muted">Destination image</dt><dd class="monospace text-text break-all mt-1">{reviewedPlan.dest}</dd></div>
          <div><dt class="text-text-muted">Source type</dt><dd class="text-text mt-1">{reviewedPlan.source_kind === 'raw' ? 'Physical raw device' : 'Image file'}</dd></div>
          <div><dt class="text-text-muted">Operation</dt><dd class="text-text mt-1">{reviewedPlan.resume ? 'Resume matching checkpoint' : 'Create new; never overwrite'}</dd></div>
          <div class="sm:col-span-2"><dt class="text-text-muted">Destination verification</dt><dd class="text-text mt-1">{reviewedPlan.verify ? 'Enabled — full SHA-256 re-read' : 'Disabled — digest is not destination-verified'}</dd></div>
        </dl>

        <div class="p-3 rounded-lg bg-bg border border-border">
          <h3 class="text-xs font-medium text-text mb-2">Outputs covered by this confirmation</h3>
          <ul class="text-xs text-text-muted space-y-1">
            {#if reviewedPlan.resume}
              <li><code class="break-all">{reviewedPlan.dest}.partial</code> (updated only after checkpoint validation)</li>
              <li><code class="break-all">{reviewedPlan.dest}.relift-map.jsonl</code> (must match the same acquisition)</li>
            {:else}
              <li><code class="break-all">{reviewedPlan.dest}.partial</code> and checkpoint map (new temporary outputs)</li>
            {/if}
            <li><code class="break-all">{reviewedPlan.dest}</code> (published only after a successful copy{reviewedPlan.verify ? ' and verification' : ''})</li>
            <li><code class="break-all">{reviewedPlan.dest}.relift.json</code> (new SHA-256 manifest)</li>
          </ul>
        </div>

        {#if reviewedPlan.source_kind === 'raw'}
          <label class="flex items-start gap-3 p-3 rounded-lg bg-error-muted/30 border border-error/30 cursor-pointer">
            <input type="checkbox" bind:checked={rawDeviceConfirmed} class="w-4 h-4 accent-accent mt-0.5" />
            <span class="text-xs text-text">I confirm <code class="break-all">{reviewedPlan.source}</code> is the exact physical device to open <strong>read-only</strong>. I have stopped using it.</span>
          </label>
        {/if}

        <label class="flex items-start gap-3 p-3 rounded-lg bg-accent-muted/30 border border-accent/30 cursor-pointer">
          <input type="checkbox" bind:checked={destinationConfirmed} class="w-4 h-4 accent-accent mt-0.5" />
          <span class="text-xs text-text">I reviewed these exact paths and outputs. The destination is on a <strong>different physical volume</strong> from the source and its backing storage. I authorize this {reviewedPlan.resume ? 'checkpoint resume' : 'new image acquisition'}.</span>
        </label>
        {#if errorMessage}<p class="text-xs text-error" role="alert">{errorMessage}</p>{/if}
      </div>
      <div class="p-4 border-t border-border flex justify-end gap-2">
        <button type="button" class="btn-secondary" onclick={closeReview}>Back to edit</button>
        <button type="button" class="btn-primary" onclick={confirmAndStart} disabled={reviewStartDisabled}>
          <HardDriveDownload class="w-4 h-4" /> Confirm and start imaging
        </button>
      </div>
    </div>
  </div>
{/if}
