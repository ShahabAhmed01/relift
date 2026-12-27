<script lang="ts">
  import { onMount } from 'svelte';
  import { SvelteMap, SvelteSet } from 'svelte/reactivity';
  import { goto } from '$app/navigation';
  import { invoke } from '@tauri-apps/api/core';
  import { open } from '@tauri-apps/plugin-dialog';
  import { listen } from '@tauri-apps/api/event';
  import {
    recoveryCommandOptions,
    runRecoveryDryRun,
    type CandidateSelectionRule,
    type RecoveryRequestInput,
    type RecoveryRequestSnapshot
  } from '../../lib/recovery-plan';
  import CaseJournalPanel from '../../lib/components/CaseJournalPanel.svelte';
  import { 
    Search, 
    ShieldCheck,
    Filter, 
    ChevronRight, 
    ChevronDown,
    AlertTriangle,
    Check, 
    CheckCheck,
    CheckCircle,
    Minus,
    FileText,
    Image,
    Video,
    Music,
    Archive,
    Database,
    HardDrive,
    Eye,
    Download,
    MoreHorizontal,
    RotateCcw,
    X,
    Square,
    Loader2
  } from '@lucide/svelte';

  // Types
  interface Candidate {
    id: number;
    name: string;
    path: string;
    size: number;
    size_human: string;
    format: string;
    category: string;
    confidence: string;
    confidence_score: number;
    confidence_reasons: string[];
    method: string;
    state: string;
    modified?: string;
    accessed?: string;
    created?: string;
    volume_offset: number;
    record_id?: string;
    complete: boolean;
    validation: string[];
  }

  interface SessionInfo {
    session_dir: string;
    source_path: string;
    source_kind: string;
    status?: string;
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

  interface CandidatePreview {
    kind: string;
    data: Record<string, any>;
    size_hint?: number;
    truncated: boolean;
  }

  type GalleryPreviewState =
    | { status: 'loading' }
    | { status: 'ready'; preview: CandidatePreview }
    | { status: 'error'; message: string };

  interface RecoveryProgress {
    index: number;
    total: number;
    percent: number;
  }

  interface CandidatePageCursor {
    id: number;
    value: unknown;
    query_signature: string;
  }

  interface CandidatePage {
    total_matching: number;
    candidates: Candidate[];
    has_more: boolean;
    before_cursor: CandidatePageCursor | null;
    after_cursor: CandidatePageCursor | null;
  }

  interface CandidateSelectionSummary {
    count: number;
    bytes: number;
  }

  // State
  let candidates = $state<Candidate[]>([]);
  let selectedIds = new SvelteSet<number>();
  let selectionRules = $state<CandidateSelectionRule[]>([]);
  let selectionCount = $state(0);
  let selectionBytes = $state(0);
  let excludedIds = new SvelteSet<number>();
  let excludedSizes = new SvelteMap<number, number>();
  let candidateTotal = $state(0);
  let pageNumber = $state(1);
  let hasPreviousPage = $state(false);
  let hasNextPage = $state(false);
  let beforeCursor = $state<CandidatePageCursor | null>(null);
  let afterCursor = $state<CandidatePageCursor | null>(null);
  let requestVersion = 0;
  let queryTimer: ReturnType<typeof setTimeout> | undefined;
  let selectionBusy = $state(false);
  let searchQuery = $state('');
  let selectedType = $state<string>('all');
  let selectedConfidence = $state<string>('all');
  let sortColumn = $state<string>('name');
  let sortDirection = $state<'asc' | 'desc'>('asc');
  let showPreview = $state(false);
  let previewCandidate: Candidate | null = $state(null);
  let caseJournalOpen = $state(false);
  let caseJournalDir = $state('');
  let caseFocusCandidate = $state<{ id: number; name: string } | null>(null);
  let previewData: CandidatePreview | null = $state(null);
  let previewLoading = $state(false);
  let previewError = $state('');
  let previewGeneration = 0;
  let galleryView = $state(false);
  let galleryPage = $state(0);
  let galleryGeneration = 0;
  const GALLERY_PAGE_SIZE = 6;
  const GALLERY_MAX_PREVIEW_BYTES = 16 * 1024 * 1024;
  const galleryPreviews = new SvelteMap<number, GalleryPreviewState>();
  let destination = $state('');
  let mapfile = $state('');
  let allowMapPartial = $state(false);
  let recovering = $state(false);
  let planning = $state(false);
  let cancelRequested = $state(false);
  let recoveryProgress = $state<RecoveryProgress>({ index: 0, total: 0, percent: 0 });
  let recoverySummary: RecoverySummary | null = $state(null);
  let dryRunSummary: RecoverySummary | null = $state(null);
  let pendingRecoveryRequest: RecoveryRequestSnapshot | null = $state(null);
  let loading = $state(true);
  // Set once the user has explicitly confirmed touching the raw source device
  // in this page; required by the backend for preview and recovery.
  let rawConfirmed = $state(false);
  let sessionStatus = $state('');
  let reportFormat = $state<'html' | 'json' | 'csv' | 'dfxml' | 'pdf'>('html');
  let exportingReport = $state(false);

  // File type categories
  const typeCategories = [
    { value: 'all', label: 'All types', icon: null },
    { value: 'image', label: 'Images', icon: Image },
    { value: 'video', label: 'Videos', icon: Video },
    { value: 'audio', label: 'Audio', icon: Music },
    { value: 'document', label: 'Documents', icon: FileText },
    { value: 'archive', label: 'Archives', icon: Archive },
    { value: 'database', label: 'Databases', icon: Database },
    { value: 'executable', label: 'Executables', icon: null },
    { value: 'source', label: 'Source code', icon: FileText },
    { value: 'other', label: 'Other', icon: null }
  ];

  const confidenceLevels = [
    { value: 'all', label: 'All confidence' },
    { value: 'verified', label: 'Verified' },
    { value: 'likely', label: 'Likely' },
    { value: 'partial', label: 'Partial' },
    { value: 'unverified', label: 'Unverified' }
  ];

  // Computed
  let totalSelected = $derived(selectionCount);
  let totalSelectedSize = $derived(selectionBytes);

  let filteredCandidates = $derived(candidates);
  let imageCandidates = $derived(candidates.filter((candidate) => candidate.category === 'image'));
  let visibleGalleryCandidates = $derived(
    imageCandidates.slice(galleryPage * GALLERY_PAGE_SIZE, (galleryPage + 1) * GALLERY_PAGE_SIZE)
  );

  let selectAllState = $derived.by<'none' | 'all' | 'partial'>(() => {
    if (filteredCandidates.length === 0) return 'none';
    if (filteredCandidates.every(isCandidateSelected)) return 'all';
    if (filteredCandidates.some(isCandidateSelected)) return 'partial';
    return 'none';
  });

  let selectAllIndeterminate = $derived(selectAllState === 'partial');
  let selectAllChecked = $derived(selectAllState === 'all');

  // Format helpers
  function formatBytes(bytes: number): string {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
  }

  function getConfidenceBadge(confidence: string) {
    const badges: Record<string, string> = {
      verified: 'badge-verified',
      likely: 'badge-likely',
      partial: 'badge-partial',
      unverified: 'badge-unverified'
    };
    return badges[confidence] || 'badge-unverified';
  }

  function getFileIcon(category: string) {
    const icons: Record<string, any> = {
      image: Image,
      video: Video,
      audio: Music,
      document: FileText,
      archive: Archive,
      database: Database
    };
    return icons[category] || FileText;
  }

  function matchesSelectionRule(candidate: Candidate, rule: CandidateSelectionRule): boolean {
    if (rule.high_confidence) {
      return candidate.confidence === 'verified' || candidate.confidence === 'likely';
    }
    if (rule.category !== 'all' && candidate.category !== rule.category) return false;
    if (rule.confidence !== 'all' && candidate.confidence !== rule.confidence) return false;
    const query = rule.search.toLowerCase();
    return !query || candidate.name.toLowerCase().includes(query) ||
      candidate.path.toLowerCase().includes(query) || candidate.format.toLowerCase().includes(query);
  }

  function isCandidateSelected(candidate: Candidate): boolean {
    const includedByRule = selectionRules.some(rule => matchesSelectionRule(candidate, rule));
    if (includedByRule && excludedIds.has(candidate.id)) return false;
    return includedByRule || selectedIds.has(candidate.id);
  }

  function setCandidateSelected(candidate: Candidate, selected: boolean) {
    const current = isCandidateSelected(candidate);
    if (current === selected) return;
    const includedByRule = selectionRules.some(rule => matchesSelectionRule(candidate, rule));
    if (includedByRule) {
      selectedIds.delete(candidate.id);
      if (selected) {
        excludedIds.delete(candidate.id);
        excludedSizes.delete(candidate.id);
      } else {
        excludedIds.add(candidate.id);
        excludedSizes.set(candidate.id, candidate.size);
      }
    } else {
      if (selected) selectedIds.add(candidate.id);
      else selectedIds.delete(candidate.id);
    }
    selectionCount = Math.max(0, selectionCount + (selected ? 1 : -1));
    selectionBytes = Math.max(0, selectionBytes + (selected ? candidate.size : -candidate.size));
  }

  function toggleSelectAll() {
    const selected = selectAllState !== 'all';
    filteredCandidates.forEach(candidate => setCandidateSelected(candidate, selected));
  }

  function toggleSelect(id: number) {
    const candidate = candidates.find(c => c.id === id);
    if (candidate) setCandidateSelected(candidate, !isCandidateSelected(candidate));
  }

  async function addSelectionRule(rule: CandidateSelectionRule) {
    if (selectionRules.some(existing => JSON.stringify(existing) === JSON.stringify(rule))) return;
    if (selectionRules.length >= 64) {
      alert('Clear the current selection before adding more selection groups.');
      return;
    }
    selectionBusy = true;
    try {
      const session = JSON.parse(sessionStorage.getItem('relift_session') || '{}');
      if (!session.session_dir) throw new Error('Session not found');
      const summary = await invoke<CandidateSelectionSummary>('candidate_selection_summary_cmd', {
        request: {
          session_dir: session.session_dir,
          rules: [...selectionRules, rule],
          ids: Array.from(selectedIds),
          excluded_ids: Array.from(excludedIds)
        }
      });
      selectionRules = [...selectionRules, rule];
      selectionCount = summary.count;
      selectionBytes = summary.bytes;
    } catch (e) {
      console.error('Failed to apply candidate selection:', e);
      alert(`Could not select candidates: ${e}`);
    } finally {
      selectionBusy = false;
    }
  }

  function selectHighConfidence() {
    void addSelectionRule({
      search: '',
      category: 'all',
      confidence: 'all',
      high_confidence: true
    });
  }

  function selectAllMatching() {
    void addSelectionRule({
      search: searchQuery,
      category: selectedType,
      confidence: selectedConfidence,
      high_confidence: false
    });
  }

  function clearSelection() {
    selectedIds.clear();
    selectionRules = [];
    excludedIds.clear();
    excludedSizes.clear();
    selectionCount = 0;
    selectionBytes = 0;
  }

  function handleSort(column: string) {
    if (sortColumn === column) {
      sortDirection = sortDirection === 'asc' ? 'desc' : 'asc';
    } else {
      sortColumn = column;
      sortDirection = 'asc';
    }
    scheduleQueryReload();
  }

  function scheduleQueryReload() {
    if (queryTimer) clearTimeout(queryTimer);
    loading = true;
    queryTimer = setTimeout(() => {
      void loadCandidates(null, false, 1);
    }, 250);
  }

  async function loadCandidates(
    cursor: CandidatePageCursor | null = null,
    before = false,
    targetPage = 1
  ) {
    const version = ++requestVersion;
    galleryGeneration += 1;
    galleryPreviews.clear();
    galleryPage = 0;
    if (selectedType !== 'image') galleryView = false;
    loading = true;
    try {
      const sessionDir = sessionStorage.getItem('relift_session');
      const session = sessionDir ? JSON.parse(sessionDir) : {};
      if (!session.session_dir) throw new Error('Session not found');
      const result = await invoke<CandidatePage>('list_candidates_page_cmd', {
        request: {
          session_dir: session.session_dir,
          search: searchQuery,
          category: selectedType,
          confidence: selectedConfidence,
          sort: sortColumn,
          descending: sortDirection === 'desc',
          cursor,
          before,
          limit: 100
        }
      });
      if (version !== requestVersion) return;
      candidates = result.candidates;
      candidateTotal = result.total_matching;
      beforeCursor = result.before_cursor;
      afterCursor = result.after_cursor;
      hasPreviousPage = before ? result.has_more : cursor !== null;
      hasNextPage = before ? cursor !== null : result.has_more;
      pageNumber = targetPage;
    } catch (e) {
      if (version !== requestVersion) return;
      console.error('Failed to load candidates:', e);
      candidates = [];
      candidateTotal = 0;
      hasPreviousPage = false;
      hasNextPage = false;
      beforeCursor = null;
      afterCursor = null;
    } finally {
      if (version === requestVersion) {
        loading = false;
        if (galleryView && selectedType === 'image' && imageCandidates.length > 0) {
          void loadGalleryPreviews();
        }
      }
    }
  }

  function nextPage() {
    if (hasNextPage && afterCursor) {
      void loadCandidates(afterCursor, false, pageNumber + 1);
    }
  }

  function previousPage() {
    if (hasPreviousPage && beforeCursor) {
      void loadCandidates(beforeCursor, true, Math.max(1, pageNumber - 1));
    }
  }

  function sessionInfo(): SessionInfo {
    const session = JSON.parse(sessionStorage.getItem('relift_session') || '{}');
    if (!session.session_dir) throw new Error('Session not found');
    return session as SessionInfo;
  }

  // Raw physical devices are only touched after an explicit per-page
  // confirmation; the backend refuses the operation without this flag.
  async function ensureRawConfirmed(): Promise<boolean> {
    const session = sessionInfo();
    if (session.source_kind !== 'raw_device') return true;
    if (rawConfirmed) return true;
    rawConfirmed = confirm(
      `"${session.source_path}" is a physical disk.\n\n` +
      'Relift opens it strictly READ-ONLY. Confirm this is the correct device ' +
      'and that you want to read from it again for this operation?'
    );
    return rawConfirmed;
  }

  async function resumeInterruptedScan() {
    try {
      const session = sessionInfo();
      if (!(await ensureRawConfirmed())) return;
      sessionStorage.setItem('relift_scan_request', JSON.stringify({
        source: session.source_path,
        session_dir: session.session_dir,
        include_live: false,
        carve: false,
        volume_indices: [],
        max_candidates: 1000000,
        carve_formats: null,
        allow_raw_device: rawConfirmed,
        resume: true,
        ntfs_extra_found: false,
        journal_after: null,
        journal_before: null,
        fat_table: 'both'
      }));
      sessionStorage.removeItem('relift_session');
      goto('/scan');
    } catch (e) {
      alert(`Could not resume the scan: ${e}`);
    }
  }

  function openCaseJournal(candidate: Candidate | null = null) {
    try {
      const session = sessionInfo();
      caseJournalDir = session.session_dir;
      caseFocusCandidate = candidate ? { id: candidate.id, name: candidate.name } : null;
      caseJournalOpen = true;
    } catch (e) {
      alert(`Could not open the case journal: ${e}`);
    }
  }

  async function exportReport() {
    if (exportingReport) return;
    exportingReport = true;
    try {
      const session = sessionInfo();
      const directory = await invoke<string>('select_directory');
      if (!directory) return;
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      const out = `${directory.replace(/[\\/]+$/, '')}/relift-report-${stamp}.${reportFormat}`;
      const report = await invoke<{ path: string; candidates_listed: number; truncated: boolean }>('export_report_cmd', {
        request: {
          session_dir: session.session_dir,
          out,
          format: reportFormat,
          limit: 0
        }
      });
      alert(`Report exported to ${report.path}\n${report.candidates_listed} candidate(s) included.`);
    } catch (e) {
      console.error('Report export failed:', e);
      alert(`Report export failed: ${e}`);
    } finally {
      exportingReport = false;
    }
  }

  async function exportSelectionList() {
    if (selectionBusy || totalSelected === 0) return;
    selectionBusy = true;
    try {
      const session = sessionInfo();
      const directory = await invoke<string>('select_directory');
      if (!directory) return;
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      const out = `${directory.replace(/[\\/]+$/, '')}/relift-selection-${stamp}.json`;
      const result = await invoke<{ path: string; candidates: number }>('export_selection_cmd', {
        request: {
          session_dir: session.session_dir,
          out,
          rules: selectionRules,
          ids: Array.from(selectedIds),
          excluded_ids: Array.from(excludedIds)
        }
      });
      alert(`Recovery selection exported to ${result.path}\n${result.candidates} candidate(s) included.`);
    } catch (e) {
      console.error('Selection export failed:', e);
      alert(`Selection export failed: ${e}`);
    } finally {
      selectionBusy = false;
    }
  }

  async function importSelectionList() {
    if (selectionBusy) return;
    selectionBusy = true;
    try {
      const selected = await open({
        multiple: false,
        directory: false,
        filters: [{ name: 'Relift recovery selection', extensions: ['json'] }]
      });
      if (!selected || Array.isArray(selected)) return;
      if (totalSelected > 0 && !confirm('Replace the current selection with the imported recovery list?')) return;
      if (!(await ensureRawConfirmed())) return;
      const session = sessionInfo();
      const result = await invoke<{ ids: number[]; summary: CandidateSelectionSummary }>('import_selection_cmd', {
        request: {
          session_dir: session.session_dir,
          selection_file: selected,
          allow_raw_device: rawConfirmed
        }
      });
      selectedIds.clear();
      for (const id of result.ids) selectedIds.add(id);
      selectionRules = [];
      excludedIds.clear();
      excludedSizes.clear();
      selectionCount = result.summary.count;
      selectionBytes = result.summary.bytes;
      alert(`Imported ${result.summary.count} revalidated candidate(s).`);
    } catch (e) {
      console.error('Selection import failed:', e);
      alert(`Selection import failed: ${e}`);
    } finally {
      selectionBusy = false;
    }
  }

  function isCurrentPreview(candidate: Candidate, generation: number): boolean {
    return generation === previewGeneration && showPreview && previewCandidate?.id === candidate.id;
  }

  function closePreview() {
    // Invalidate any response still in flight before hiding the panel.
    previewGeneration += 1;
    showPreview = false;
    previewCandidate = null;
    previewData = null;
    previewError = '';
    previewLoading = false;
  }

  async function previewFile(candidate: Candidate, existingPreview?: CandidatePreview) {
    const generation = ++previewGeneration;
    previewCandidate = candidate;
    previewData = null;
    previewError = '';
    showPreview = true;
    previewLoading = true;
    if (existingPreview) {
      previewData = existingPreview;
      previewLoading = false;
      return;
    }
    try {
      const session = sessionInfo();
      const confirmed = await ensureRawConfirmed();
      if (!isCurrentPreview(candidate, generation)) return;
      if (!confirmed) {
        previewError = 'Raw device access was not confirmed; preview cancelled.';
        return;
      }
      const data = await invoke<CandidatePreview>('candidate_preview_cmd', {
        request: {
          session_dir: session.session_dir,
          candidate_id: candidate.id,
          max_bytes: 1024 * 1024,
          allow_raw_device: rawConfirmed
        }
      });
      if (!isCurrentPreview(candidate, generation)) return;
      previewData = data;
    } catch (e) {
      if (!isCurrentPreview(candidate, generation)) return;
      console.error('Preview failed:', e);
      previewError = String(e);
    } finally {
      // A newer preview owns the loading indicator once generations differ.
      if (generation === previewGeneration) previewLoading = false;
    }
  }

  async function openPhotoGrid() {
    galleryView = true;
    galleryPage = 0;
    await loadGalleryPreviews();
  }

  async function moveGalleryPage(delta: number) {
    const pageCount = Math.ceil(imageCandidates.length / GALLERY_PAGE_SIZE);
    const nextPage = Math.max(0, Math.min(pageCount - 1, galleryPage + delta));
    if (nextPage === galleryPage) return;
    galleryGeneration += 1;
    galleryPreviews.clear();
    galleryPage = nextPage;
    await loadGalleryPreviews();
  }

  function showResultsTable() {
    galleryView = false;
    galleryGeneration += 1;
    for (const candidate of visibleGalleryCandidates) {
      if (galleryPreviews.get(candidate.id)?.status === 'loading') {
        galleryPreviews.delete(candidate.id);
      }
    }
  }

  async function loadGalleryPreviews() {
    const generation = ++galleryGeneration;
    const targets = [...visibleGalleryCandidates].filter((candidate) => !galleryPreviews.has(candidate.id));
    if (targets.length === 0) return;

    let confirmed: boolean;
    try {
      confirmed = await ensureRawConfirmed();
    } catch (error) {
      if (generation !== galleryGeneration || !galleryView) return;
      for (const candidate of targets) {
        galleryPreviews.set(candidate.id, { status: 'error', message: String(error) });
      }
      return;
    }
    if (generation !== galleryGeneration || !galleryView) return;
    if (!confirmed) {
      for (const candidate of targets) {
        galleryPreviews.set(candidate.id, { status: 'error', message: 'Preview cancelled.' });
      }
      return;
    }

    const eligible: Candidate[] = [];
    for (const candidate of targets) {
      if (candidate.size > GALLERY_MAX_PREVIEW_BYTES) {
        galleryPreviews.set(candidate.id, {
          status: 'error',
          message: 'Over the 16 MiB thumbnail read limit.'
        });
      } else {
        galleryPreviews.set(candidate.id, { status: 'loading' });
        eligible.push(candidate);
      }
    }

    if (eligible.length === 0) return;

    try {
      const session = sessionInfo();
      let nextIndex = 0;
      const worker = async () => {
        while (nextIndex < eligible.length) {
          if (generation !== galleryGeneration || !galleryView) return;
          const candidate = eligible[nextIndex++];
          try {
            const preview = await invoke<CandidatePreview>('candidate_preview_cmd', {
              request: {
                session_dir: session.session_dir,
                candidate_id: candidate.id,
                max_bytes: GALLERY_MAX_PREVIEW_BYTES,
                allow_raw_device: rawConfirmed
              }
            });
            if (generation !== galleryGeneration || !galleryView) return;
            if (preview.kind !== 'image' || typeof preview.data.data_base64 !== 'string') {
              galleryPreviews.set(candidate.id, { status: 'error', message: 'No image thumbnail is available.' });
            } else {
              galleryPreviews.set(candidate.id, { status: 'ready', preview });
            }
          } catch (error) {
            if (generation !== galleryGeneration || !galleryView) return;
            galleryPreviews.set(candidate.id, { status: 'error', message: String(error) });
          }
        }
      };
      await Promise.all(Array.from({ length: Math.min(2, eligible.length) }, () => worker()));
    } catch (error) {
      if (generation !== galleryGeneration || !galleryView) return;
      for (const candidate of eligible) {
        if (galleryPreviews.get(candidate.id)?.status === 'loading') {
          galleryPreviews.set(candidate.id, { status: 'error', message: String(error) });
        }
      }
    }
  }

  function recoveryRequestInput(): RecoveryRequestInput {
    const session = sessionInfo();
    return {
      session_dir: session.session_dir,
      dest: destination,
      ids: selectedIds,
      selection_rules: selectionRules,
      excluded_ids: excludedIds,
      mapfile,
      allow_map_partial: allowMapPartial
    };
  }

  async function runRecovery(
    request: RecoveryRequestSnapshot,
    dryRun: boolean
  ): Promise<RecoverySummary> {
    if (!(await ensureRawConfirmed())) {
      throw new Error('Raw device access was not confirmed; recovery cancelled.');
    }
    return await invoke<RecoverySummary>('recover_cmd', {
      options: recoveryCommandOptions(request, dryRun, rawConfirmed)
    });
  }

  function recoveryGuards(): boolean {
    if (selectionBusy || loading || recovering || planning) return false;
    if (totalSelected === 0) {
      alert('No files selected');
      return false;
    }
    if (!destination) {
      alert('Please select a destination folder');
      return false;
    }
    return true;
  }

  // Both recovery buttons create the same dry-run plan and pending snapshot.
  // Only the plan modal's "Start recovery" can write, using that exact snapshot.
  async function planRecovery() {
    if (!recoveryGuards()) return;
    planning = true;
    dryRunSummary = null;
    pendingRecoveryRequest = null;
    try {
      const plan = await runRecoveryDryRun(
        recoveryRequestInput(),
        (request) => runRecovery(request, true)
      );
      pendingRecoveryRequest = plan.request;
      dryRunSummary = plan.summary;
    } catch (e) {
      pendingRecoveryRequest = null;
      console.error('Dry run failed:', e);
      alert(`Dry run failed: ${e}`);
    } finally {
      planning = false;
    }
  }

  async function confirmAndRecover() {
    if (!dryRunSummary || !pendingRecoveryRequest || recovering || planning) return;
    const request = pendingRecoveryRequest;
    dryRunSummary = null;
    pendingRecoveryRequest = null;
    recovering = true;
    cancelRequested = false;
    recoverySummary = null;
    let stopListening: (() => void) | undefined;
    try {
      stopListening = await listen<RecoveryProgress>('recover-progress', (event) => {
        recoveryProgress = event.payload;
      });
      recoverySummary = await runRecovery(request, false);
    } catch (e) {
      console.error('Recovery failed:', e);
      alert(`Recovery failed: ${e}`);
    } finally {
      stopListening?.();
      recovering = false;
    }
  }

  async function cancelRecovery() {
    if (!recovering) return;
    cancelRequested = true;
    try {
      await invoke('cancel_recover_cmd');
    } catch (e) {
      console.error('Cancel request failed:', e);
    }
  }

  async function selectDestination() {
    try {
      const path = await invoke<string>('select_directory');
      if (path) {
        destination = path;
      }
    } catch (e) {
      console.error('Destination selection failed:', e);
    }
  }

  async function selectMapfile() {
    try {
      const selected = await open({
        multiple: false,
        directory: false,
        filters: [
          { name: 'ddrescue mapfiles', extensions: ['map', 'txt'] },
          { name: 'All files', extensions: ['*'] }
        ]
      });
      if (!selected || Array.isArray(selected)) return;
      mapfile = selected;
      // Partial output always requires a fresh, explicit opt-in for this map.
      allowMapPartial = false;
    } catch (e) {
      console.error('Mapfile selection failed:', e);
      alert(`Could not select a mapfile: ${e}`);
    }
  }

  function clearMapfile() {
    mapfile = '';
    allowMapPartial = false;
  }

  onMount(() => {
    try {
      sessionStatus = sessionInfo().status || '';
    } catch {
      sessionStatus = '';
    }
    void loadCandidates();
    return () => {
      if (queryTimer) clearTimeout(queryTimer);
      requestVersion++;
    };
  });
</script>

<div class="min-h-screen flex flex-col">
  <!-- Header -->
  <header class="border-b border-border px-4 py-3 flex items-center justify-between sticky top-0 z-40 bg-bg/95 backdrop-blur-sm">
    <div class="flex items-center gap-3">
      <button class="btn-ghost p-2" onclick={() => goto('/')} aria-label="Back">
        <RotateCcw class="w-5 h-5" />
      </button>
      <img src="/brand/relift-mark.svg" alt="" class="w-8 h-8 rounded-lg" />
      <div>
        <h1 class="text-lg font-semibold text-text">Results</h1>
        <p class="text-xs text-text-muted">
          {candidateTotal.toLocaleString()} matching candidates · page {pageNumber}
        </p>
      </div>
    </div>
    <div class="flex items-center gap-2 flex-wrap justify-end">
      {#if ['cancelled', 'failed', 'scanning'].includes(sessionStatus)}
        <button class="btn-secondary text-xs" onclick={resumeInterruptedScan}>
          <RotateCcw class="w-4 h-4" /> Resume scan
        </button>
      {/if}
      <button class="btn-ghost text-xs" onclick={() => openCaseJournal()}>
        <ShieldCheck class="w-4 h-4" /> Case journal
      </button>
      <button class="btn-ghost text-xs" onclick={importSelectionList} disabled={selectionBusy}>
        <FileText class="w-4 h-4" /> Import list
      </button>
      <button class="btn-ghost text-xs" onclick={exportSelectionList} disabled={selectionBusy || totalSelected === 0}>
        <Download class="w-4 h-4" /> Export selection
      </button>
      <label class="sr-only" for="report-format">Report format</label>
      <select id="report-format" bind:value={reportFormat} class="input text-xs w-24" disabled={exportingReport}>
        <option value="html">HTML</option>
        <option value="json">JSON</option>
        <option value="csv">CSV</option>
        <option value="dfxml">DFXML</option>
        <option value="pdf">PDF</option>
      </select>
      <button class="btn-ghost text-xs" onclick={exportReport} disabled={exportingReport}>
        {#if exportingReport}<Loader2 class="animate-spin w-4 h-4" />{:else}<Download class="w-4 h-4" />{/if}
        Export report
      </button>
      <span class="text-xs text-text-muted monospace">
        {totalSelected} selected · {formatBytes(totalSelectedSize)}
      </span>
    </div>
  </header>

  <!-- Main Content -->
  <main class="flex-1 overflow-hidden flex">
    <!-- Sidebar: Filters & Folder Tree -->
    <aside class="w-72 flex-shrink-0 border-r border-border flex flex-col">
      <!-- Filter Bar -->
      <div class="p-3 border-b border-border space-y-3">
        <div>
          <label class="label" for="candidate-search">Search</label>
          <div class="relative">
            <Search class="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-text-subtle" />
            <input
              id="candidate-search"
              type="text"
              bind:value={searchQuery}
              oninput={scheduleQueryReload}
              placeholder="Search name, path, format…"
              class="input pl-9"
            />
          </div>
        </div>
        
        <div>
          <label class="label" for="candidate-type">Type</label>
          <select id="candidate-type" bind:value={selectedType} onchange={scheduleQueryReload} class="input">
            {#each typeCategories as cat}
              <option value={cat.value}>{cat.label}</option>
            {/each}
          </select>
        </div>
        
        <div>
          <label class="label" for="candidate-confidence">Confidence</label>
          <select id="candidate-confidence" bind:value={selectedConfidence} onchange={scheduleQueryReload} class="input">
            {#each confidenceLevels as conf}
              <option value={conf.value}>{conf.label}</option>
            {/each}
          </select>
        </div>
        
        <div class="flex gap-2">
          <button class="btn-ghost text-xs flex-1" onclick={selectHighConfidence} disabled={selectionBusy}>
            {#if selectionBusy}<Loader2 class="w-3 h-3 animate-spin" />{:else}<CheckCheck class="w-3 h-3" />{/if} Select Verified+
          </button>
          <button class="btn-ghost text-xs flex-1" onclick={clearSelection} disabled={selectionBusy}>
            <X class="w-3 h-3" /> Clear
          </button>
        </div>
      </div>

    </aside>

    <!-- Main Area: Results Table + Preview -->
    <div class="flex-1 flex flex-col overflow-hidden">
      <!-- Table Toolbar -->
      <div class="p-3 border-b border-border flex flex-wrap items-center gap-3">
        <div class="flex items-center gap-2">
          <label class="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={selectAllChecked}
              indeterminate={selectAllIndeterminate}
              onchange={toggleSelectAll}
              disabled={selectionBusy || loading}
              class="w-4 h-4 accent-accent"
            />
            <span class="text-sm text-text-muted">Select this page</span>
          </label>
        </div>
        <button class="btn-ghost text-xs" onclick={selectAllMatching} disabled={selectionBusy || loading || candidateTotal === 0}>
          Select all {candidateTotal.toLocaleString()} matching
        </button>
        <div class="flex-1"></div>
        {#if selectedType === 'image'}
          <div class="flex items-center gap-1" role="group" aria-label="Image results view">
            <button
              class="btn-ghost text-xs"
              aria-pressed={!galleryView}
              onclick={showResultsTable}
            >List</button>
            <button
              class="btn-ghost text-xs"
              aria-pressed={galleryView}
              onclick={openPhotoGrid}
              disabled={loading || imageCandidates.length === 0 || galleryView}
            ><Image class="w-3 h-3" /> Photo grid</button>
          </div>
        {/if}
      </div>

      <!-- Results Table -->
      <div class="flex-1 overflow-auto table-container scrollbar-thin">
        {#if loading}
          <div class="p-8 text-center text-text-muted">
            <Loader2 class="w-8 h-8 animate-spin mx-auto mb-2 text-accent" />
            <p>Loading candidates…</p>
          </div>
        {:else if galleryView}
          {#if imageCandidates.length === 0}
            <div class="p-8 text-center text-text-muted">
              <Image class="w-12 h-12 mx-auto mb-2 text-text-subtle" />
              <p>No images are on this results page.</p>
            </div>
          {:else}
            <section class="p-4" aria-labelledby="photo-grid-heading">
              <div class="flex flex-wrap items-start justify-between gap-3 mb-4">
                <div>
                  <h2 id="photo-grid-heading" class="font-medium text-text">Photo review</h2>
                  <p class="text-xs text-text-muted mt-1">
                    Read-only thumbnails load from the source, six at a time. Each image read is capped at 16 MiB (up to 96 MiB per batch).
                  </p>
                </div>
                <div class="flex items-center gap-2">
                  <span class="text-xs text-text-muted">
                    {galleryPage * GALLERY_PAGE_SIZE + 1}–{Math.min((galleryPage + 1) * GALLERY_PAGE_SIZE, imageCandidates.length)} of {imageCandidates.length} images on this results page
                  </span>
                  <button
                    class="btn-ghost p-2"
                    onclick={() => void moveGalleryPage(-1)}
                    disabled={galleryPage === 0}
                    aria-label="Previous photo thumbnails"
                  ><ChevronRight class="w-4 h-4 rotate-180" /></button>
                  <button
                    class="btn-ghost p-2"
                    onclick={() => void moveGalleryPage(1)}
                    disabled={(galleryPage + 1) * GALLERY_PAGE_SIZE >= imageCandidates.length}
                    aria-label="Next photo thumbnails"
                  ><ChevronRight class="w-4 h-4" /></button>
                </div>
              </div>

              <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-3" role="list" aria-label="Image candidates">
                {#each visibleGalleryCandidates as candidate (candidate.id)}
                  {@const thumbnailState = galleryPreviews.get(candidate.id)}
                  <article class="card p-3 min-w-0" role="listitem">
                    <button
                      type="button"
                      class="w-full aspect-[4/3] rounded bg-bg border border-border flex items-center justify-center overflow-hidden focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent"
                      onclick={() => previewFile(candidate, thumbnailState?.status === 'ready' ? thumbnailState.preview : undefined)}
                      aria-label={`Open preview for ${candidate.name}`}
                    >
                      {#if thumbnailState?.status === 'ready'}
                        <img
                          class="max-w-full max-h-full object-contain"
                          src={`data:image/png;base64,${thumbnailState.preview.data.data_base64}`}
                          alt={`Thumbnail of ${candidate.name}`}
                          loading="lazy"
                        />
                      {:else if thumbnailState?.status === 'loading'}
                        <span class="text-xs text-text-muted flex items-center gap-2"><Loader2 class="w-4 h-4 animate-spin" /> Loading thumbnail…</span>
                      {:else if thumbnailState?.status === 'error'}
                        <span class="text-xs text-text-muted px-3 text-center">{thumbnailState.message}</span>
                      {:else}
                        <span class="text-xs text-text-muted flex items-center gap-2"><Image class="w-5 h-5" /> Waiting for thumbnail…</span>
                      {/if}
                    </button>
                    <div class="mt-3 flex items-start gap-2">
                      <input
                        type="checkbox"
                        checked={isCandidateSelected(candidate)}
                        onchange={() => toggleSelect(candidate.id)}
                        disabled={selectionBusy || loading}
                        class="mt-1 w-4 h-4 accent-accent"
                        aria-label={`Select ${candidate.name} for recovery`}
                      />
                      <div class="min-w-0 flex-1">
                        <p class="text-sm font-medium text-text truncate" title={candidate.name}>{candidate.name}</p>
                        <p class="text-xs text-text-muted truncate" title={candidate.path}>{candidate.path || '/'}</p>
                        <div class="flex items-center gap-2 mt-2">
                          <span class="text-xs text-text-muted">{candidate.size_human}</span>
                          <span class={getConfidenceBadge(candidate.confidence)}>{candidate.confidence}</span>
                        </div>
                      </div>
                    </div>
                  </article>
                {/each}
              </div>
            </section>
          {/if}
        {:else if filteredCandidates.length === 0}
          <div class="p-8 text-center text-text-muted">
            <Search class="w-12 h-12 mx-auto mb-2 text-text-subtle" />
            <p>No candidates match your filters</p>
          </div>
        {:else}
          <table class="table">
            <thead>
              <tr>
                <th class="w-10">
                  <input
                    type="checkbox"
                    checked={selectAllChecked}
                    indeterminate={selectAllIndeterminate}
                    onchange={toggleSelectAll}
                    disabled={selectionBusy || loading}
                    class="w-4 h-4 accent-accent"
                    aria-label="Select this page"
                  />
                </th>
                <th class="w-10"></th>
        <th onclick={() => handleSort('name')} class="cursor-pointer select-none flex items-center gap-1">
                  Name {sortColumn === 'name' ? (sortDirection === 'asc' ? '↑' : '↓') : ''}
                </th>
                <th onclick={() => handleSort('path')} class="cursor-pointer select-none flex items-center gap-1 hidden sm:table-cell">
                  Path {sortColumn === 'path' ? (sortDirection === 'asc' ? '↑' : '↓') : ''}
                </th>
                <th onclick={() => handleSort('size')} class="cursor-pointer select-none flex items-center gap-1 monospace">
                  Size {sortColumn === 'size' ? (sortDirection === 'asc' ? '↑' : '↓') : ''}
                </th>
                <th onclick={() => handleSort('format')} class="cursor-pointer select-none flex items-center gap-1 hidden md:table-cell">
                  Type {sortColumn === 'format' ? (sortDirection === 'asc' ? '↑' : '↓') : ''}
                </th>
                <th onclick={() => handleSort('confidence')} class="cursor-pointer select-none flex items-center gap-1">
                  Confidence {sortColumn === 'confidence' ? (sortDirection === 'asc' ? '↑' : '↓') : ''}
                </th>
                <th onclick={() => handleSort('modified')} class="cursor-pointer select-none flex items-center gap-1 hidden lg:table-cell">
                  Modified {sortColumn === 'modified' ? (sortDirection === 'asc' ? '↑' : '↓') : ''}
                </th>
                <th class="w-10"></th>
              </tr>
            </thead>
            <tbody>
              {#each filteredCandidates as candidate}
                {@const CandidateIcon = getFileIcon(candidate.category)}
                <tr class={candidate.complete ? '' : 'opacity-60'} class:selected={isCandidateSelected(candidate)}>
                  <td>
                    <input
                      type="checkbox"
                      checked={isCandidateSelected(candidate)}
                      onchange={() => toggleSelect(candidate.id)}
                      disabled={selectionBusy || loading}
                      class="w-4 h-4 accent-accent"
                    />
                  </td>
                  <td>
                    <CandidateIcon class="w-4 h-4 text-text-muted" />
                  </td>
                  <td class="font-mono truncate max-w-[200px]" title={candidate.name}>
                    {candidate.name}
                  </td>
                  <td class="hidden sm:table-cell text-text-muted truncate max-w-[200px]" title={candidate.path}>
                    {candidate.path || '/'}
                  </td>
                  <td class="monospace text-text">{candidate.size_human}</td>
                  <td class="hidden md:table-cell">
                    <span class="text-xs text-text-muted uppercase">{candidate.format}</span>
                  </td>
                  <td>
                    <span class={getConfidenceBadge(candidate.confidence)}>
                      {candidate.confidence.charAt(0).toUpperCase() + candidate.confidence.slice(1)}
                    </span>
                  </td>
                  <td class="hidden lg:table-cell text-text-muted monospace text-xs">
                    {candidate.modified ? new Date(candidate.modified).toLocaleString() : '—'}
                  </td>
                  <td>
                    <button
                      class="btn-ghost p-1"
                      onclick={() => previewFile(candidate)}
                      aria-label="Preview"
                    >
                      <Eye class="w-4 h-4" />
                    </button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>

      <div class="border-t border-border px-3 py-2 flex items-center justify-between gap-3">
        <span class="text-xs text-text-muted">
          Page {pageNumber} · {candidates.length} of {candidateTotal.toLocaleString()} matching
        </span>
        <div class="flex items-center gap-2">
          <button class="btn-ghost p-2" onclick={previousPage} disabled={!hasPreviousPage || loading} aria-label="Previous page">
            <ChevronRight class="w-4 h-4 rotate-180" />
          </button>
          <button class="btn-ghost p-2" onclick={nextPage} disabled={!hasNextPage || loading} aria-label="Next page">
            <ChevronRight class="w-4 h-4" />
          </button>
        </div>
      </div>

      <!-- Damaged-media recovery map -->
      <div class="border-t border-border px-3 py-2 flex flex-wrap items-center gap-x-3 gap-y-2">
        <div class="flex items-center gap-2 min-w-0">
          <label for="recovery-mapfile" class="text-xs text-text-muted">Rescue map</label>
          <input
            id="recovery-mapfile"
            type="text"
            value={mapfile}
            title={mapfile || 'No mapfile'}
            placeholder="No mapfile — read the whole source"
            readonly
            class="input w-64 bg-surface text-xs"
          />
          <button
            class="btn-ghost p-2"
            onclick={selectMapfile}
            disabled={planning || recovering}
            aria-label="Browse for recovery mapfile"
          >
            <MoreHorizontal class="w-4 h-4" />
          </button>
          {#if mapfile}
            <button
              class="btn-ghost p-2"
              onclick={clearMapfile}
              disabled={planning || recovering}
              aria-label="Clear recovery mapfile"
            >
              <X class="w-4 h-4" />
            </button>
          {/if}
        </div>
        <label class="flex items-center gap-2 text-xs text-text-muted">
          <input
            type="checkbox"
            bind:checked={allowMapPartial}
            disabled={!mapfile || planning || recovering}
            class="accent-accent"
          />
          <span>Zero-fill missing ranges <span class="text-text-subtle">(partial, never verified)</span></span>
        </label>
        <span class="text-xs text-text-subtle">Otherwise, files touching bad or unfinished ranges are skipped.</span>
      </div>

      <!-- Recovery Bar -->
      <div class="border-t border-border p-3 bg-bg/80 backdrop-blur-sm flex items-center justify-between gap-4">
        <div class="flex items-center gap-3">
          <label class="flex items-center gap-2">
            <HardDrive class="w-4 h-4" />
            <input
              type="text"
              bind:value={destination}
              placeholder="Destination folder (different drive)"
              readonly
              class="input w-64 bg-surface"
            />
            <button class="btn-ghost p-2" onclick={selectDestination} aria-label="Browse">
              <MoreHorizontal class="w-4 h-4" />
            </button>
          </label>
        </div>
        <div class="flex-1"></div>
        <div class="flex items-center gap-3">
          <span class="text-sm text-text-muted">
            {totalSelected} files · {formatBytes(totalSelectedSize)}
          </span>
          {#if recovering}
            <button class="btn-secondary min-w-[110px]" onclick={cancelRecovery} disabled={cancelRequested}>
              <Square class="w-4 h-4" /> {cancelRequested ? 'Cancelling…' : 'Cancel'}
            </button>
          {:else}
            <button
              class="btn-secondary min-w-[110px]"
              onclick={planRecovery}
              disabled={selectionBusy || loading || planning || totalSelected === 0 || !destination}
            >
              {#if planning}<Loader2 class="animate-spin w-4 h-4" />{:else}<Eye class="w-4 h-4" />{/if}
              Dry run
            </button>
          {/if}
          <button
            class="btn-primary min-w-[160px]"
            onclick={planRecovery}
            disabled={selectionBusy || loading || recovering || planning || totalSelected === 0 || !destination}
          >
            {#if recovering}
              <Loader2 class="animate-spin w-4 h-4" /> Recovering…
            {:else if planning}
              <Loader2 class="animate-spin w-4 h-4" /> Planning…
            {:else}
              <Download class="w-4 h-4" /> Review & recover {totalSelected} files
            {/if}
          </button>
        </div>
      </div>
    </div>
  </main>

  <!-- Preview Panel -->
      {#if showPreview && previewCandidate}
    {@const PreviewIcon = getFileIcon(previewCandidate.category)}
    <div class="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm">
      <div class="bg-surface border border-border rounded-lg shadow-lg w-full max-w-3xl max-h-[80vh] flex flex-col overflow-hidden">
        <div class="p-3 border-b border-border flex items-center justify-between">
          <div class="flex items-center gap-3">
            <PreviewIcon class="w-6 h-6 text-accent" />
            <div>
              <p class="font-medium text-text truncate max-w-[300px]">{previewCandidate.name}</p>
              <p class="text-xs text-text-muted">{previewCandidate.path}</p>
            </div>
          </div>
          <button class="btn-ghost p-2" onclick={closePreview} aria-label="Close preview">
            <X class="w-5 h-5" />
          </button>
        </div>
        <div class="p-4 overflow-auto flex-1">
          <div class="grid gap-3">
            <div class="card p-3">
              <h4 class="text-sm font-medium text-text-muted mb-2">Metadata</h4>
              <dl class="grid grid-cols-2 gap-2 text-sm">
                <dt class="text-text-muted">Format</dt>
                <dd class="text-text font-mono">{previewCandidate.format}</dd>
                <dt class="text-text-muted">Size</dt>
                <dd class="text-text monospace">{previewCandidate.size_human}</dd>
                <dt class="text-text-muted">Confidence</dt>
                <dd class="text-text"><span class={getConfidenceBadge(previewCandidate.confidence)}>{previewCandidate.confidence}</span></dd>
                <dt class="text-text-muted">Method</dt>
                <dd class="text-text capitalize">{previewCandidate.method}</dd>
                <dt class="text-text-muted">Modified</dt>
                <dd class="text-text">{previewCandidate.modified || '—'}</dd>
                <dt class="text-text-muted">Created</dt>
                <dd class="text-text">{previewCandidate.created || '—'}</dd>
                <dt class="text-text-muted">State</dt>
                <dd class="text-text capitalize">{previewCandidate.state}</dd>
                <dt class="text-text-muted">Complete</dt>
                <dd class="text-text">{previewCandidate.complete ? 'Yes' : 'Partial'}</dd>
              </dl>
              <button
                class="btn-secondary text-xs mt-3"
                onclick={() => openCaseJournal(previewCandidate)}
              >
                <ShieldCheck class="w-3.5 h-3.5" /> Review in case journal
              </button>
            </div>
            {#if previewCandidate.confidence_reasons.length}
              <div class="card p-3">
                <h4 class="text-sm font-medium text-text-muted mb-2">Confidence reasons</h4>
                <ul class="text-sm text-text space-y-1">
                  {#each previewCandidate.confidence_reasons as reason}
                    <li class="flex items-start gap-2">
                      <CheckCircle class="w-4 h-4 flex-shrink-0 text-success mt-0.5" />
                      <span>{reason}</span>
                    </li>
                  {/each}
                </ul>
              </div>
            {/if}
            {#if previewCandidate.validation.length}
              <div class="card p-3">
                <h4 class="text-sm font-medium text-text-muted mb-2">Validation</h4>
                <ul class="text-sm text-text space-y-1">
                  {#each previewCandidate.validation as v}
                    <li class="flex items-start gap-2">
                      <CheckCircle class="w-4 h-4 flex-shrink-0 text-success mt-0.5" />
                      <span>{v}</span>
                    </li>
                  {/each}
                </ul>
              </div>
            {/if}
            <div class="card p-3">
              <h4 class="text-sm font-medium text-text-muted mb-2">Content preview (read-only, from source)</h4>
              {#if previewLoading}
                <div class="flex items-center gap-2 text-sm text-text-muted">
                  <Loader2 class="w-4 h-4 animate-spin" /> Reading a bounded range from the read-only source…
                </div>
              {:else if previewError}
                <p class="text-sm text-error break-all">{previewError}</p>
              {:else if previewData}
                {#if previewData.kind === 'image' && previewData.data.data_base64}
                  <img
                    src={`data:image/png;base64,${previewData.data.data_base64}`}
                    alt={previewCandidate.name}
                    class="max-h-96 rounded border border-border mx-auto"
                  />
                  <p class="text-xs text-text-muted mt-2 text-center">
                    {previewData.data.source_width}×{previewData.data.source_height} source →
                    {previewData.data.width}×{previewData.data.height} thumbnail
                  </p>
                {:else if previewData.kind === 'text'}
                  <pre class="text-xs whitespace-pre-wrap break-all max-h-96 overflow-auto bg-bg p-2 rounded">{previewData.data.content}</pre>
                {:else if previewData.data.hex}
                  <pre class="text-xs font-mono whitespace-pre-wrap break-all max-h-96 overflow-auto bg-bg p-2 rounded">{previewData.data.hex}</pre>
                  {#if previewData.data.note}
                    <p class="text-xs text-warning mt-1">{previewData.data.note}</p>
                  {/if}
                {:else}
                  <p class="text-sm text-text-muted">
                    {previewData.kind} · head {previewData.data.head_bytes ?? '?'} bytes
                    {#if previewData.data.duration_seconds != null}
                      · ~{Number(previewData.data.duration_seconds).toFixed(1)}s
                    {/if}
                  </p>
                  {#if previewData.data.data_base64}
                    <p class="text-xs text-text-subtle mt-1 break-all font-mono">{String(previewData.data.data_base64).slice(0, 120)}…</p>
                  {/if}
                {/if}
                {#if previewData.truncated}
                  <p class="text-xs text-warning mt-2">Preview is truncated to the first 1 MiB of the file.</p>
                {/if}
              {:else}
                <p class="text-sm text-text-muted">No preview available.</p>
              {/if}
            </div>
          </div>
        </div>
      </div>
    </div>
  {/if}

  <!-- Dry-Run Plan Modal -->
  {#if dryRunSummary && !recovering && !planning}
    <div class="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm">
      <div class="bg-surface border border-border rounded-lg shadow-lg w-full max-w-md p-6">
        <div class="text-center mb-4">
          <div class="w-16 h-16 rounded-full bg-accent-muted flex items-center justify-center mx-auto mb-3">
            <Eye class="w-8 h-8 text-accent" />
          </div>
          <h2 class="text-lg font-semibold text-text">Recovery plan (dry run)</h2>
          <p class="text-sm text-text-muted mt-1">Nothing was written. Review the plan, then start the real recovery.</p>
        </div>
        <dl class="grid grid-cols-2 gap-2 text-sm mb-4">
          <dt class="text-text-muted">Destination</dt>
          <dd class="text-text font-medium truncate" title={dryRunSummary.destination}>{dryRunSummary.destination}</dd>
          <dt class="text-text-muted">Files considered</dt>
          <dd class="text-text font-medium">{dryRunSummary.considered}</dd>
          <dt class="text-text-muted">Planned to write</dt>
          <dd class="text-text font-medium">{dryRunSummary.attempted}</dd>
          <dt class="text-text-muted">Planned bytes</dt>
          <dd class="text-text font-medium monospace">{dryRunSummary.bytes_planned_human}</dd>
          {#if dryRunSummary.mapfile}
            <dt class="text-text-muted">Mapfile</dt>
            <dd class="text-text font-medium truncate" title={dryRunSummary.mapfile}>{dryRunSummary.mapfile}</dd>
            <dt class="text-text-muted">Map-incomplete</dt>
            <dd class="text-text font-medium">
              {dryRunSummary.map_incomplete}{dryRunSummary.allow_map_partial ? ' (zero-filled, unverified)' : ' (skipped)'}
            </dd>
          {/if}
        </dl>
        {#if dryRunSummary.map_incomplete > 0}
          <div class="card p-3 border-border/50 bg-warning-muted/30 mb-4">
            <p class="text-sm text-text-muted">
              {dryRunSummary.map_incomplete} file(s) touch bad or unfinished ranges.
              {dryRunSummary.allow_map_partial
                ? 'Missing bytes will be zero-filled; outputs are partial and never verified.'
                : 'Those files will be skipped.'}
            </p>
          </div>
        {/if}
        {#if dryRunSummary.warnings.length}
          <div class="card p-3 border-border/50 bg-warning-muted/30 mb-4">
            <ul class="text-sm text-text-muted space-y-1">
              {#each dryRunSummary.warnings as warning}
                <li class="flex items-start gap-2">
                  <AlertTriangle class="w-4 h-4 flex-shrink-0 mt-0.5 text-warning" />
                  <span>{warning}</span>
                </li>
              {/each}
            </ul>
          </div>
        {/if}
        <div class="flex gap-2">
          <button class="btn-secondary flex-1" onclick={() => { dryRunSummary = null; pendingRecoveryRequest = null; }}>
            Close
          </button>
          <button class="btn-primary flex-1" onclick={confirmAndRecover}>
            <Download class="w-4 h-4" /> Start recovery
          </button>
        </div>
      </div>
    </div>
  {/if}

  <!-- Recovery Result Modal -->
  {#if recoverySummary && !recovering}
    {@const cancelled = cancelRequested}
    {@const issues = recoverySummary.partial > 0 || recoverySummary.failed > 0}
    {@const title = cancelled ? 'Recovery Cancelled' : issues ? 'Recovery Finished With Issues' : 'Recovery Complete'}
    <div class="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm">
      <div class="bg-surface border border-border rounded-lg shadow-lg w-full max-w-md p-6">
        <div class="text-center mb-4">
          <div class="w-16 h-16 rounded-full flex items-center justify-center mx-auto mb-3 {cancelled || issues ? 'bg-warning-muted' : 'bg-success-muted'}">
            <CheckCircle class="w-8 h-8 {cancelled || issues ? 'text-warning' : 'text-success'}" />
          </div>
          <h2 class="text-lg font-semibold text-text">{title}</h2>
          {#if cancelled}
            <p class="text-sm text-text-muted mt-1">Stopped early; already-written files are kept and marked partial.</p>
          {/if}
        </div>
        <dl class="grid grid-cols-2 gap-2 text-sm mb-4">
          <dt class="text-text-muted">Recovered</dt>
          <dd class="text-text font-medium">{recoverySummary.succeeded}</dd>
          <dt class="text-text-muted">Partial</dt>
          <dd class="text-text font-medium text-warning">{recoverySummary.partial}</dd>
          <dt class="text-text-muted">Failed</dt>
          <dd class="text-text font-medium text-error">{recoverySummary.failed}</dd>
          <dt class="text-text-muted">Bytes</dt>
          <dd class="text-text font-medium monospace">{recoverySummary.bytes_written_human}</dd>
        </dl>
        <div class="flex gap-2">
          <button class="btn-secondary flex-1" onclick={() => { recoverySummary = null; }}>
            Close
          </button>
          <button class="btn-primary flex-1" onclick={() => { recoverySummary = null; goto('/'); }}>
            Recover More
          </button>
        </div>
      </div>
    </div>
  {/if}

  {#if caseJournalOpen && caseJournalDir}
    <CaseJournalPanel
      sessionDir={caseJournalDir}
      candidate={caseFocusCandidate}
      onclose={() => { caseJournalOpen = false; caseFocusCandidate = null; }}
    />
  {/if}
</div>
