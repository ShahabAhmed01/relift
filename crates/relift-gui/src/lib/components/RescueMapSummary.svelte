<script lang="ts">
  import {
    formatRescueBytes,
    formatRescuePercent,
    formatRescueRange,
    rescueMapStatusLabel,
    type RescueMapSummary
  } from '../rescue-map';

  let {
    summary,
    title = 'Map byte accounting',
    description = 'Percentages describe bytes in this source-sized map, not file recovery or filesystem coverage.'
  }: {
    summary: RescueMapSummary;
    title?: string;
    description?: string;
  } = $props();
</script>

<section class="rounded-lg border border-border bg-bg p-3" aria-label={title}>
  <h3 class="text-sm font-medium text-text">{title}</h3>
  <p class="text-xs text-text-muted mt-1">{description}</p>
  <dl class="grid grid-cols-3 gap-2 mt-3 text-xs">
    <div class="p-2 rounded bg-surface">
      <dt class="text-text-muted">Good</dt>
      <dd class="text-text mt-1">{formatRescueBytes(summary.good_bytes)}</dd>
      <dd class="text-text-muted mt-0.5">{formatRescuePercent(summary.good_percent)}</dd>
    </div>
    <div class="p-2 rounded bg-surface">
      <dt class="text-text-muted">Bad</dt>
      <dd class="text-text mt-1">{formatRescueBytes(summary.bad_bytes)}</dd>
      <dd class="text-text-muted mt-0.5">{formatRescuePercent(summary.bad_percent)}</dd>
    </div>
    <div class="p-2 rounded bg-surface">
      <dt class="text-text-muted">Unknown</dt>
      <dd class="text-text mt-1">{formatRescueBytes(summary.unknown_bytes)}</dd>
      <dd class="text-text-muted mt-0.5">{formatRescuePercent(summary.unknown_percent)}</dd>
    </div>
  </dl>

  <div class="space-y-2 mt-3" aria-label="Map status percentages">
    {#each [
      { label: 'Good', percent: summary.good_percent, className: 'bg-success' },
      { label: 'Bad', percent: summary.bad_percent, className: 'bg-error' },
      { label: 'Unknown / not rescued', percent: summary.unknown_percent, className: 'bg-warning' }
    ] as item}
      <div class="flex items-center gap-2 text-xs">
        <span class="w-32 text-text-muted">{item.label}</span>
        <div
          class="progress-bar flex-1 mb-0"
          role="progressbar"
          aria-label={`${item.label} map bytes`}
          aria-valuemin="0"
          aria-valuemax="100"
          aria-valuenow={Math.round(item.percent)}
          aria-valuetext={formatRescuePercent(item.percent)}
        >
          <div class={`progress-fill ${item.className}`} style={`width: ${Math.max(0, Math.min(100, item.percent))}%`}></div>
        </div>
        <span class="w-12 text-right text-text-muted">{formatRescuePercent(item.percent)}</span>
      </div>
    {/each}
  </div>

  <div class="mt-3 overflow-x-auto">
    <table class="w-full text-xs border-collapse">
      <caption class="text-left text-text-muted mb-2">
        {summary.run_count} map range{summary.run_count === 1 ? '' : 's'}; offsets are byte offsets and ends are exclusive.
      </caption>
      <thead>
        <tr class="text-left text-text-muted border-b border-border">
          <th scope="col" class="py-1 pr-2 font-medium">Status</th>
          <th scope="col" class="py-1 pr-2 font-medium">Range</th>
          <th scope="col" class="py-1 font-medium">Size</th>
        </tr>
      </thead>
      <tbody>
        {#each summary.ranges as range}
          <tr class="border-b border-border/50">
            <td class="py-1.5 pr-2 text-text">{rescueMapStatusLabel(range.status)}</td>
            <td class="py-1.5 pr-2 monospace text-text-muted">{formatRescueRange(range)}</td>
            <td class="py-1.5 monospace text-text-muted">{formatRescueBytes(range.size)}</td>
          </tr>
        {:else}
          <tr><td colspan="3" class="py-2 text-text-muted">No ranges are available.</td></tr>
        {/each}
      </tbody>
    </table>
    {#if summary.ranges_truncated}
      <p class="text-xs text-text-muted mt-2" role="note">
        Only the first {summary.ranges.length} ranges are shown for readability; the percentages and totals include all {summary.run_count} ranges.
      </p>
    {/if}
  </div>
</section>
