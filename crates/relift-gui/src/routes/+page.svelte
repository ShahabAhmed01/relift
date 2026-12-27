<script lang="ts">
  import { onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import { invoke } from '@tauri-apps/api/core';
  import { open } from '@tauri-apps/plugin-dialog';
  import { 
    HardDrive,
    HardDriveDownload,
    Usb, 
    Database, 
    Info, 
    ChevronRight,
    Settings,
    Loader2,
  } from '@lucide/svelte';

  // Types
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

  // State
  let devices = $state<DeviceInfo[]>([]);
  let selectedDevice: DeviceInfo | null = $state(null);
  let selectedImage: string | null = $state(null);
  let loading = $state(false);
  let showAdvanced = $state(false);
  let scanMode = $state<'quick' | 'deep'>('quick');
  let includeLive = $state(false);
  let showImagePicker = $state(false);
  // Comma-separated carve format names for deep scans; empty means all formats.
  let carveFormats = $state('');
  // NTFS "extra found" pass: search for FILE records outside the live $MFT
  // extents (moved/extended/overwritten tables). Opt-in.
  let ntfsExtraFound = $state(false);
  // ext4magic-style jbd2 journal time window (Unix epoch seconds); empty = no
  // window (historical newest-copy-first behaviour).
  let journalAfter = $state('');
  let journalBefore = $state('');
  // Which FAT allocation-table copy chain recovery may use (FAT12/16/32).
  let fatTable = $state<'fat1' | 'fat2' | 'both'>('both');
  // Base folder for scan sessions. Must be on a different volume than the
  // source image; the backend rejects a session dir that shares it.
  let sessionBase = $state('');
  let rawPath = $state('');

  // Boot-sector check state
  let fsChecking = $state(false);
  let fsCheckResult = $state<{
    kind: string;
    volume_offset: number;
    volume_length: number;
    copies: Array<{offset: number; label: string; intact: boolean; failure?: string; summary: string}>;
    verdict: string;
    any_intact: boolean;
  } | null>(null);

  // Computed
  let scanDisabled = $derived(!selectedDevice && !selectedImage);

  function getKindIcon(kind: string) {
    if (kind.includes('usb') || kind.includes('removable')) return Usb;
    if (kind.includes('nvme') || kind.includes('ssd')) return Database;
    return HardDrive;
  }

  async function loadDevices() {
    try {
      const result = await invoke<DeviceInfo[]>('list_devices_cmd');
      devices = result;
    } catch (e) {
      console.error('Failed to load devices:', e);
    }
  }

  function useExactRawPath() {
    const path = rawPath.trim();
    if (!path) return;
    selectedDevice = {
      path,
      kind: 'disk',
      size_human: 'unknown until confirmed',
      accessible: false,
      access_probed: false,
      note: 'Manual raw path; not opened yet'
    };
    selectedImage = null;
    showImagePicker = false;
  }

  async function handleImageSelect() {
    try {
      const path = await open({
        multiple: false,
        filters: [
          { name: 'Raw Disk Images', extensions: ['img', 'dd', 'raw'] },
          { name: 'All Files', extensions: ['*'] }
        ]
      });
      if (path) {
        selectedImage = Array.isArray(path) ? path[0] : path;
        selectedDevice = null;
        showImagePicker = true;
      }
    } catch (e) {
      console.error('Image selection failed:', e);
    }
  }

  async function startScan() {
    if (!selectedDevice && !selectedImage) return;

    const source = selectedImage || selectedDevice!.path;
    const isRawDevice = !selectedImage && ['disk', 'volume'].includes(selectedDevice!.kind);
    let allowRawDevice = false;
    if (isRawDevice) {
      allowRawDevice = confirm(
        `"${source}" is a physical disk.\n\n` +
        'Relift opens it strictly READ-ONLY and never writes to it, but you should ' +
        'stop using the drive now to avoid overwriting deleted data.\n\n' +
        'Confirm that this is the correct device and that you want to scan it read-only?'
      );
      if (!allowRawDevice) return;
    }

    loading = true;
    try {
      const sessionDir = await getSessionDir(source);

      const formats = carveFormats
        .split(',')
        .map((f) => f.trim())
        .filter((f) => f.length > 0);
      const parseEpoch = (value: string): number | null => {
        const trimmed = value.trim();
        if (!trimmed) return null;
        if (!/^\d+$/.test(trimmed)) {
          throw new Error(`"${trimmed}" is not a Unix epoch seconds value`);
        }
        return Number(trimmed);
      };
      const after = parseEpoch(journalAfter);
      const before = parseEpoch(journalBefore);
      if (after !== null && before !== null && after > before) {
        throw new Error(
          'The journal time window is empty: the "after" bound is later than the "before" bound'
        );
      }
      sessionStorage.setItem('relift_scan_request', JSON.stringify({
        source,
        session_dir: sessionDir,
        include_live: includeLive,
        carve: scanMode === 'deep',
        volume_indices: [],
        max_candidates: 1000000,
        carve_formats: formats.length > 0 ? formats : null,
        allow_raw_device: allowRawDevice,
        ntfs_extra_found: ntfsExtraFound,
        journal_after: after,
        journal_before: before,
        fat_table: fatTable
      }));
      sessionStorage.removeItem('relift_session');
      goto('/scan');
    } catch (e) {
      console.error('Scan failed:', e);
      alert(`Scan failed: ${e}`);
    } finally {
      loading = false;
    }
  }

  async function getSessionDir(source: string): Promise<string> {
    if (!sessionBase) {
      sessionBase = (await invoke<string>('get_sessions_dir')) || '.';
    }
    const name = source.replace(/[\\/:*?"<>|]/g, '_');
    return `${sessionBase.replace(/[\\/]+$/, '')}/relift_session_${name}_${Date.now()}`;
  }

  async function browseSessionBase() {
    try {
      const path = await invoke<string>('select_directory');
      if (path) sessionBase = path;
    } catch (e) {
      console.error('Session folder selection failed:', e);
    }
  }

  async function startFsCheck() {
    if (!selectedDevice && !selectedImage) return;
    const source = selectedImage || selectedDevice!.path;
    const isRawDevice = !selectedImage && ['disk', 'volume'].includes(selectedDevice!.kind);
    let allowRawDevice = false;
    if (isRawDevice) {
      allowRawDevice = confirm(
        `"${source}" is a physical disk.\n\n` +
        'The boot-sector check opens it strictly READ-ONLY, but you should stop ' +
        'using the drive now to avoid overwriting deleted data.\n\n' +
        'Confirm that this is the correct device and inspect it read-only?'
      );
      if (!allowRawDevice) return;
    }

    fsChecking = true;
    fsCheckResult = null;
    try {
      const result = await invoke<{
        kind: string;
        volume_offset: number;
        volume_length: number;
        copies: Array<{offset: number; label: string; intact: boolean; failure?: string; summary: string}>;
        verdict: string;
        any_intact: boolean;
      }>('fs_check_cmd', {
        options: {
          source,
          allow_raw_device: allowRawDevice
        }
      });
      fsCheckResult = {
        kind: result.kind,
        volume_offset: result.volume_offset,
        volume_length: result.volume_length,
        copies: result.copies,
        verdict: result.verdict,
        any_intact: result.any_intact,
      };
    } catch (e) {
      console.error('Boot-sector check failed:', e);
      alert(`Boot-sector check failed: ${e}`);
    } finally {
      fsChecking = false;
    }
  }

  function formatBytes(bytes: number): string {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
  }

  onMount(async () => {
    await loadDevices();
  });
</script>

<div class="min-h-screen flex flex-col">
  <!-- Header -->
  <header class="border-b border-border px-4 py-3 flex items-center justify-between">
    <div class="flex items-center gap-3">
      <img src="/brand/relift-mark.svg" alt="" class="w-9 h-9 rounded-xl" />
      <div>
        <h1 class="text-lg font-semibold text-text">Relift</h1>
        <p class="text-xs text-text-muted">Read-only deleted-file recovery</p>
      </div>
    </div>
    <div class="flex items-center gap-2">
      <a href="/image" class="btn-secondary" title="Create a read-only disk image on separate media">
        <HardDriveDownload class="w-4 h-4" />
        <span class="hidden sm:inline">Create image</span>
      </a>
      <button class="btn-ghost p-2" onclick={() => showAdvanced = !showAdvanced} aria-label="Advanced options">
        <Settings class="w-5 h-5" />
      </button>
    </div>
  </header>

  <!-- Main Content -->
  <main class="flex-1 overflow-auto p-4">
    <!-- Safety Notice -->
    <div class="mb-4 p-3 rounded-lg bg-warning-muted border border-warning/30 flex items-start gap-3">
      <Info class="w-5 h-5 text-warning flex-shrink-0 mt-0.5" />
      <div class="text-sm text-text">
        <strong>Important:</strong> Stop using the drive immediately. Do not write anything to it. 
        Recover files to a <strong>different physical drive</strong>. 
        Continued use can overwrite deleted data. If the drive is failing, stop
        and consider professional recovery or create an image with a separate
        destination before scanning.
      </div>
    </div>

    <!-- Device List -->
    <section class="mb-6">
      <div class="flex items-center justify-between mb-3">
        <h2 class="text-base font-medium text-text">Select a source</h2>
        <button class="btn-secondary text-sm" onclick={handleImageSelect}>
          <Database class="w-4 h-4" />
          Open disk image…
        </button>
      </div>

      {#if showImagePicker}
        <div class="mb-4 p-4 rounded-lg bg-surface border border-border">
          <p class="text-sm text-text-muted mb-2">Selected image: <code class="monospace">{selectedImage}</code></p>
          <button class="btn-ghost text-sm" onclick={() => { selectedImage = null; showImagePicker = false; }}>
            Change image
          </button>
        </div>
      {/if}

      <details class="mb-4 rounded-lg bg-surface border border-border p-3">
        <summary class="text-sm text-text cursor-pointer">Use an exact raw device path</summary>
        <form class="mt-3" onsubmit={(event) => { event.preventDefault(); useExactRawPath(); }}>
          <label class="label" for="raw-device-path">Physical disk or volume path</label>
          <div class="flex flex-col sm:flex-row gap-2">
            <input
              id="raw-device-path"
              type="text"
              bind:value={rawPath}
              placeholder="Examples: /dev/sdb or \\.\PhysicalDrive1"
              class="input flex-1 monospace"
              autocomplete="off"
              spellcheck="false"
            />
            <button type="submit" class="btn-secondary" disabled={!rawPath.trim()}>Select path</button>
          </div>
          <p class="text-xs text-text-muted mt-2">
            Nothing is opened yet. Relift asks for confirmation before reading this exact path.
          </p>
        </form>
      </details>

      <div class="grid gap-3" style="grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));">
        {#each devices as device}
          {@const DeviceIcon = getKindIcon(device.kind)}
          <button
            class="card card-elevated p-4 text-left transition-all duration-120 flex flex-col"
            class:ring-2={selectedDevice?.path === device.path}
            class:ring-accent={selectedDevice?.path === device.path}
            class:bg-surface-hover={selectedDevice?.path === device.path}
            onclick={() => { selectedDevice = device; selectedImage = null; showImagePicker = false; }}
            disabled={!device.accessible && device.access_probed}
            aria-pressed={selectedDevice?.path === device.path}
          >
            <div class="flex items-start gap-3 mb-3">
              <div class="w-10 h-10 rounded-lg bg-surface border border-border flex items-center justify-center flex-shrink-0">
                <DeviceIcon class="w-5 h-5 text-text-muted" />
              </div>
              <div class="flex-1 min-w-0">
                <div class="flex items-center gap-2 flex-wrap">
                  <span class="font-medium text-text truncate">{device.path}</span>
                  <span class="badge badge-unverified">{device.kind.toUpperCase()}</span>
                </div>
                <div class="flex items-center gap-2 text-xs text-text-muted mt-1 flex-wrap">
                  {#if device.label}
                    <span>Label: {device.label}</span>
                  {/if}
                  {#if device.filesystem}
                    <span>FS: {device.filesystem.toUpperCase()}</span>
                  {/if}
                  <span>{device.size_human}</span>
                </div>
              </div>
            </div>

            <div class="flex items-center justify-between pt-3 border-t border-border">
              <span class={device.access_probed ? (device.accessible ? 'badge badge-success' : 'badge badge-warning') : 'badge badge-unverified'}>
                {device.access_probed ? (device.accessible ? 'Accessible' : 'Unavailable') : 'Not probed'}
              </span>
              {#if device.note}
                <span class="text-xs text-text-muted truncate max-w-[150px]" title={device.note}>{device.note}</span>
              {/if}
            </div>

            {#if device.access_probed && !device.accessible}
              <div class="mt-3 p-2 rounded bg-error-muted text-error text-xs">
                The operating system did not allow access; elevated privileges may be required.
              </div>
            {/if}
          </button>
        {/each}

        {#if devices.length === 0}
          <div class="col-span-full card p-8 text-center text-text-muted">
            <HardDrive class="w-12 h-12 mx-auto mb-3 text-text-subtle" />
            <p>No mounted volumes detected</p>
            <p class="text-xs mt-1">Open an image or enter an exact raw path above</p>
          </div>
        {/if}
      </div>
    </section>

    <!-- Scan strategy -->
    <section class="mb-6" aria-labelledby="scan-strategy-heading">
      <div class="mb-3">
        <h2 id="scan-strategy-heading" class="text-base font-medium text-text">Choose a scan</h2>
        <p class="text-xs text-text-muted mt-1">
          Start with file-system records for recent deletions, or search file contents when those records may be gone.
        </p>
      </div>
      <div class="grid gap-3 sm:grid-cols-2" role="group" aria-label="Scan strategy">
        <button
          type="button"
          class="card card-elevated p-4 text-left transition-all duration-120"
          class:ring-2={scanMode === 'quick'}
          class:ring-accent={scanMode === 'quick'}
          class:bg-surface-hover={scanMode === 'quick'}
          aria-pressed={scanMode === 'quick'}
          onclick={() => scanMode = 'quick'}
        >
          <span class="flex items-center justify-between gap-2">
            <span class="font-medium text-text">Quick scan</span>
            <span class="badge badge-success">Recommended first</span>
          </span>
          <span class="block text-sm text-text-muted mt-2">
            Reads file-system records. Usually faster and more likely to retain original names and folders when those records survive.
          </span>
        </button>
        <button
          type="button"
          class="card card-elevated p-4 text-left transition-all duration-120"
          class:ring-2={scanMode === 'deep'}
          class:ring-accent={scanMode === 'deep'}
          class:bg-surface-hover={scanMode === 'deep'}
          aria-pressed={scanMode === 'deep'}
          onclick={() => scanMode = 'deep'}
        >
          <span class="flex items-center justify-between gap-2">
            <span class="font-medium text-text">Deep scan</span>
            <span class="badge badge-unverified">Takes longer</span>
          </span>
          <span class="block text-sm text-text-muted mt-2">
            Adds validated file-signature carving. Useful after formatting or file-system damage; carved results may lack names and include extra matches.
          </span>
        </button>
      </div>
    </section>

    <!-- Advanced Options -->
    {#if showAdvanced}
      <section class="mb-6 card p-4 animate-fade-in">
        <h3 class="text-sm font-medium text-text mb-3 flex items-center gap-2">
          <Settings class="w-4 h-4" />
          Advanced scan options
        </h3>
        <div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label class="label" for="include-live">Include live files</label>
            <label class="flex items-center gap-2 cursor-pointer">
              <input id="include-live" type="checkbox" bind:checked={includeLive} class="w-4 h-4 accent-accent" />
              <span class="text-sm text-text">List non-deleted files</span>
            </label>
          </div>
          <div>
            <label class="label" for="ntfs-extra-found">NTFS extra found</label>
            <label class="flex items-center gap-2 cursor-pointer">
              <input
                id="ntfs-extra-found"
                type="checkbox"
                bind:checked={ntfsExtraFound}
                class="w-4 h-4 accent-accent"
              />
              <span class="text-sm text-text">Search for orphan MFT records</span>
            </label>
            <p class="text-xs text-text-muted mt-1">
              NTFS only: also scan the volume for FILE records outside the live
              $MFT (moved, extended, or overwritten tables). Results are marked
              partial.
            </p>
          </div>
          <div class="sm:col-span-2">
            <span class="label">jbd2 journal time window (ext3/ext4, epoch seconds)</span>
            <div class="flex gap-2 items-center">
              <input
                id="journal-after"
                type="text"
                inputmode="numeric"
                bind:value={journalAfter}
                placeholder="after (empty = off)"
                class="input flex-1"
              />
              <span class="text-sm text-text-muted">to</span>
              <input
                id="journal-before"
                type="text"
                inputmode="numeric"
                bind:value={journalBefore}
                placeholder="before (empty = off)"
                class="input flex-1"
              />
            </div>
            <p class="text-xs text-text-muted mt-1">
              Limits which journaled inode copies may rebuild deleted files
              (ext4magic style). Leave empty for the default behaviour.
            </p>
          </div>
          <div>
            <label class="label" for="fat-table">FAT table (FAT12/16/32)</label>
            <select id="fat-table" bind:value={fatTable} class="input w-full">
              <option value="both">Both (whichever is better)</option>
              <option value="fat1">FAT1 only</option>
              <option value="fat2">FAT2 only</option>
            </select>
            <p class="text-xs text-text-muted mt-1">
              Which allocation-table copy chain recovery may use. The scan warns
              if the two copies disagree.
            </p>
          </div>
          {#if scanMode === 'deep'}
            <div class="sm:col-span-2">
              <label class="label" for="carve-formats">Carve formats (optional)</label>
              <input
                id="carve-formats"
                type="text"
                bind:value={carveFormats}
                placeholder="empty = all formats, e.g. jpg, png, pdf, docx"
                class="input w-full"
              />
              <p class="text-xs text-text-muted mt-1">Comma-separated format names; invalid names are rejected at scan start.</p>
            </div>
          {/if}
          <div class="sm:col-span-2">
            <label class="label" for="session-base">Session folder (output — different volume than the source)</label>
            <div class="flex gap-2">
              <input
                id="session-base"
                type="text"
                bind:value={sessionBase}
                placeholder="Default: system temp folder"
                class="input flex-1"
              />
              <button class="btn-secondary" onclick={browseSessionBase}>Browse…</button>
            </div>
            <p class="text-xs text-text-muted mt-1">
              Scan results are written here. Relift refuses a session folder on the same
              volume as the source image.
            </p>
          </div>
        </div>
      </section>
    {/if}

    <!-- Filesystem check -->
    <section class="mb-6 card p-4 animate-fade-in">
      <h3 class="text-sm font-medium text-text mb-3 flex items-center gap-2">
        <HardDrive class="w-4 h-4" />
        Boot-sector redundancy check
      </h3>
      <p class="text-xs text-text-muted mb-3">
        Inspects primary boot/superblock and all documented redundant copies
        (FAT32 backup boot + FSInfo, exFAT backup boot region, NTFS
        $MFTMirr). Read-only; nothing is written to media.
      </p>
      <div class="flex gap-2">
        <button
          class="btn-secondary min-w-[200px]"
          onclick={startFsCheck}
          disabled={fsChecking || !selectedDevice && !selectedImage}
        >
          {#if fsChecking}<Loader2 class="animate-spin w-4 h-4" />{:else}<HardDrive class="w-4 h-4" />{/if}
          Check boot sectors
        </button>
      </div>
      {#if fsCheckResult}
        <div class="mt-3 p-3 rounded-lg border border-border/50">
          <h4 class="text-sm font-medium text-text mb-2">
            Verdict: <span class={fsCheckResult.verdict === 'intact' ? 'text-success' : 'text-warning'}>
              {fsCheckResult.verdict}
            </span>
          </h4>
          <p class="text-xs text-text-muted">
            {fsCheckResult.copies.length} copy(s) checked,
            {fsCheckResult.copies.filter(c => c.intact).length} intact
          </p>
          <ul class="text-xs text-text-muted space-y-1 mt-2">
            {#each fsCheckResult.copies as copy}
              <li class="flex items-start gap-2">
                <span class={copy.intact ? 'text-success' : 'text-error'}>
                  {copy.intact ? '●' : '●'}
                </span>
                <span class="text-sm">{copy.label}</span>
                <span class="monospace">{copy.offset}</span>
                {#if copy.failure}
                  <span class="text-error">{copy.failure}</span>
                {/if}
              </li>
            {/each}
          </ul>
        </div>
      {/if}
    </section>

    <!-- Primary Action -->
    <div class="sticky bottom-0 bg-bg/80 backdrop-blur-sm border-t border-border px-4 py-4 flex justify-end">
      <button
        class="btn btn-primary w-full sm:w-auto min-w-[200px]"
        onclick={startScan}
        disabled={scanDisabled || loading}
      >
        {#if loading}
          <svg class="animate-spin -ml-1 mr-2 h-4 w-4" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4" />
            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" />
          </svg>
          Scanning…
        {:else}
          Start {scanMode === 'quick' ? 'quick' : 'deep'} scan
        {/if}
      </button>
    </div>
  </main>
</div>
