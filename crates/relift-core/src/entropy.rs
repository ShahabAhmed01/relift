//! Block-level entropy mapping.
//!
//! Entropy is a cheap triage signal for unallocated space: long runs near 8.0
//! bits/byte usually mean compressed or encrypted data (or a wiped region),
//! while long runs near 0.0 mean zero-filled space. Neither is proof of
//! anything, but the map tells an investigator where to spend carving time and
//! which regions are unlikely to contain plaintext documents.
//!
//! The analyzer streams the source in fixed-size blocks, so memory use depends
//! on the number of blocks (one small record each), not on the source size. The
//! HTML renderer aggregates blocks into a fixed-width SVG heatmap, so a
//! multi-gigabyte window still produces a small report.

use serde_json::json;

use crate::error::Result;
use crate::source::ReadOnlySource;
use crate::util::shannon_entropy;

/// Entropy at or above this value is treated as "high" (compressed/encrypted).
pub const HIGH_ENTROPY: f64 = 7.5;
/// Entropy at or below this value is treated as "low" (text/structured data).
pub const LOW_ENTROPY: f64 = 2.0;

#[derive(Debug, Clone)]
pub struct EntropyOptions {
    pub block_size: usize,
    pub max_blocks: usize,
    /// Maximum number of runs retained per class (the counts are still exact).
    pub max_runs: usize,
}

impl Default for EntropyOptions {
    fn default() -> Self {
        Self {
            block_size: 4096,
            max_blocks: 2_000_000,
            max_runs: 1000,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EntropyBlock {
    /// Absolute offset in the source.
    pub offset: u64,
    pub length: usize,
    pub entropy: f64,
}

#[derive(Debug, Clone, Copy)]
pub struct EntropyRun {
    pub start: u64,
    pub end: u64,
    pub blocks: u64,
}

impl EntropyRun {
    pub fn to_json(self) -> serde_json::Value {
        json!({
            "start": self.start,
            "end": self.end,
            "blocks": self.blocks,
        })
    }
}

#[derive(Debug, Clone)]
pub struct EntropyMap {
    pub window_offset: u64,
    pub window_length: u64,
    pub block_size: usize,
    pub blocks: Vec<EntropyBlock>,
    /// 16 bins covering 0.0..=8.0 in 0.5-bit steps.
    pub histogram: [u64; 16],
    pub mean_entropy: f64,
    pub high_runs: Vec<EntropyRun>,
    pub low_runs: Vec<EntropyRun>,
    pub zero_runs: Vec<EntropyRun>,
    pub high_run_count: u64,
    pub low_run_count: u64,
    pub zero_run_count: u64,
    pub truncated: bool,
}

impl EntropyMap {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "window": {
                "offset": self.window_offset,
                "length": self.window_length,
            },
            "block_size": self.block_size,
            "blocks": self.blocks.iter().map(|b| json!({
                "offset": b.offset,
                "length": b.length,
                "entropy": round3(b.entropy),
            })).collect::<Vec<_>>(),
            "histogram": self.histogram,
            "mean_entropy": round3(self.mean_entropy),
            "high_entropy_runs": self.high_runs.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
            "low_entropy_runs": self.low_runs.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
            "zero_runs": self.zero_runs.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
            "high_run_count": self.high_run_count,
            "low_run_count": self.low_run_count,
            "zero_run_count": self.zero_run_count,
            "truncated": self.truncated,
        })
    }
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

/// Analyze a window and return one entropy value per block.
pub fn analyze(
    source: &dyn ReadOnlySource,
    base: u64,
    length: u64,
    options: &EntropyOptions,
) -> Result<EntropyMap> {
    let base = base.min(source.len());
    let end = base.saturating_add(length).min(source.len());
    let block_size = options.block_size.max(64);
    let window_length = end.saturating_sub(base);
    let total_blocks = window_length.div_ceil(block_size as u64);
    let take_blocks = total_blocks.min(options.max_blocks as u64);
    let mut blocks = Vec::with_capacity(take_blocks as usize);
    let mut histogram = [0u64; 16];
    let mut sum = 0.0f64;

    let mut offset = base;
    while offset < end && blocks.len() < options.max_blocks {
        let take = (end - offset).min(block_size as u64) as usize;
        let buf = source.read_vec(offset, take as u64)?;
        let entropy = shannon_entropy(&buf);
        let bin = ((entropy / 0.5).floor() as usize).min(15);
        histogram[bin] += 1;
        sum += entropy;
        blocks.push(EntropyBlock {
            offset,
            length: take,
            entropy,
        });
        offset += take as u64;
    }

    let mean_entropy = if blocks.is_empty() {
        0.0
    } else {
        sum / blocks.len() as f64
    };
    let (high_runs, high_run_count) = find_runs(&blocks, options.max_runs, |e| e >= HIGH_ENTROPY);
    let (low_runs, low_run_count) = find_runs(&blocks, options.max_runs, |e| e <= LOW_ENTROPY);
    let (zero_runs, zero_run_count) = find_runs(&blocks, options.max_runs, |e| e == 0.0);

    Ok(EntropyMap {
        window_offset: base,
        window_length,
        block_size,
        blocks,
        histogram,
        mean_entropy,
        high_runs,
        low_runs,
        zero_runs,
        high_run_count,
        low_run_count,
        zero_run_count,
        truncated: total_blocks > take_blocks,
    })
}

fn find_runs(
    blocks: &[EntropyBlock],
    max_runs: usize,
    predicate: impl Fn(f64) -> bool,
) -> (Vec<EntropyRun>, u64) {
    let mut runs = Vec::new();
    let mut count = 0u64;
    let mut current: Option<(u64, u64, u64)> = None;
    for block in blocks {
        if predicate(block.entropy) {
            let end = block.offset + block.length as u64;
            current = Some(match current {
                Some((start, _, n)) => (start, end, n + 1),
                None => (block.offset, end, 1),
            });
        } else if let Some((start, end, n)) = current.take() {
            count += 1;
            if runs.len() < max_runs {
                runs.push(EntropyRun {
                    start,
                    end,
                    blocks: n,
                });
            }
        }
    }
    if let Some((start, end, n)) = current {
        count += 1;
        if runs.len() < max_runs {
            runs.push(EntropyRun {
                start,
                end,
                blocks: n,
            });
        }
    }
    (runs, count)
}

/// Render a self-contained HTML report with an inline SVG heatmap.
pub fn render_html(map: &EntropyMap, label: &str) -> String {
    let width = 1000usize;
    let height = 140usize;
    let columns = map.blocks.len().min(width).max(1);
    let mut buckets = vec![(0.0f64, 0usize); columns];
    if !map.blocks.is_empty() {
        for (i, block) in map.blocks.iter().enumerate() {
            let column = i * columns / map.blocks.len();
            let bucket = &mut buckets[column.min(columns - 1)];
            bucket.0 += block.entropy;
            bucket.1 += 1;
        }
    }
    let mut rects = String::new();
    let column_width = width as f64 / columns as f64;
    for (i, (sum, count)) in buckets.iter().enumerate() {
        let entropy = if *count == 0 {
            0.0
        } else {
            sum / *count as f64
        };
        let color = entropy_color(entropy);
        let x = i as f64 * column_width;
        rects.push_str(&format!(
            "<rect x=\"{x:.2}\" y=\"0\" width=\"{:.2}\" height=\"{height}\" fill=\"{color}\"><title>{:.3} bits/byte</title></rect>",
            column_width.max(0.5),
            entropy
        ));
    }

    let mut histogram = String::new();
    let max_bin = map.histogram.iter().copied().max().unwrap_or(0).max(1);
    for (i, count) in map.histogram.iter().enumerate() {
        let h = (*count as f64 / max_bin as f64) * 80.0;
        let x = 20 + i * 30;
        histogram.push_str(&format!(
            "<rect x=\"{x}\" y=\"{:.2}\" width=\"22\" height=\"{h:.2}\" fill=\"{}\"><title>{:.1}-{:.1}: {count}</title></rect>",
            100.0 - h,
            entropy_color(i as f64 * 0.5 + 0.25),
            i as f64 * 0.5,
            i as f64 * 0.5 + 0.5
        ));
        histogram.push_str(&format!(
            "<text x=\"{}\" y=\"115\" font-size=\"9\" text-anchor=\"middle\" fill=\"#888\">{}</text>",
            x + 11,
            i
        ));
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Relift entropy map — {label}</title>
<style>
body{{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#111;color:#ddd;margin:24px}}
h1{{font-size:20px;margin:0 0 4px}} .muted{{color:#888;font-size:13px}}
.card{{background:#1b1b1b;border:1px solid #2c2c2c;border-radius:8px;padding:16px;margin:16px 0}}
table{{border-collapse:collapse;font-size:13px}} td,th{{padding:3px 10px;border-bottom:1px solid #2c2c2c;text-align:left}}
code{{color:#9cdcfe}}
</style></head><body>
<h1>Relift entropy map</h1>
<div class="muted">{label} · window {window_offset:#x}..{window_end:#x} · block {block_size} bytes · {blocks} blocks</div>
<div class="card"><svg viewBox="0 0 {width} {height}" width="100%" height="{height}" preserveAspectRatio="none" role="img" aria-label="Entropy heatmap">{rects}</svg>
<div class="muted">Blue = low entropy, red = high entropy (7.5+). Hover a column for its mean.</div></div>
<div class="card"><h2 style="font-size:15px">Histogram (0–8 bits/byte, 0.5-bit bins)</h2>
<svg viewBox="0 0 520 130" width="100%" height="130">{histogram}</svg></div>
<div class="card"><h2 style="font-size:15px">Summary</h2>
<table>
<tr><th>Mean entropy</th><td>{mean:.3} bits/byte</td></tr>
<tr><th>High-entropy runs (≥ {high})</th><td>{high_count}</td></tr>
<tr><th>Low-entropy runs (≤ {low})</th><td>{low_count}</td></tr>
<tr><th>Zero-filled runs</th><td>{zero_count}</td></tr>
<tr><th>Truncated</th><td>{truncated}</td></tr>
</table></div>
<div class="card"><h2 style="font-size:15px">Largest high-entropy runs</h2>{high_table}</div>
<div class="card"><h2 style="font-size:15px">Largest zero-filled runs</h2>{zero_table}</div>
</body></html>"#,
        label = html_escape(label),
        window_offset = map.window_offset,
        window_end = map.window_offset + map.window_length,
        block_size = map.block_size,
        blocks = map.blocks.len(),
        width = width,
        height = height,
        rects = rects,
        histogram = histogram,
        mean = map.mean_entropy,
        high = HIGH_ENTROPY,
        low = LOW_ENTROPY,
        high_count = map.high_run_count,
        low_count = map.low_run_count,
        zero_count = map.zero_run_count,
        truncated = map.truncated,
        high_table = runs_table(&map.high_runs),
        zero_table = runs_table(&map.zero_runs),
    )
}

fn runs_table(runs: &[EntropyRun]) -> String {
    if runs.is_empty() {
        return "<div class=\"muted\">None.</div>".into();
    }
    let mut sorted = runs.to_vec();
    sorted.sort_by_key(|r| std::cmp::Reverse(r.end - r.start));
    let mut out = String::from("<table><tr><th>Start</th><th>End</th><th>Bytes</th></tr>");
    for run in sorted.iter().take(20) {
        out.push_str(&format!(
            "<tr><td><code>{:#x}</code></td><td><code>{:#x}</code></td><td>{}</td></tr>",
            run.start,
            run.end,
            run.end - run.start
        ));
    }
    out.push_str("</table>");
    out
}

fn entropy_color(entropy: f64) -> String {
    if entropy <= 0.0 {
        return "#202020".into();
    }
    let t = (entropy / 8.0).clamp(0.0, 1.0);
    // Blue (220°) at low entropy through cyan/green/yellow to red (0°).
    let hue = 220.0 * (1.0 - t);
    format!("hsl({hue:.0}, 85%, 50%)")
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    #[test]
    fn zero_and_random_blocks_are_classified() {
        let mut data = vec![0u8; 8192];
        let mut x = 0x1234_5678u32;
        for b in &mut data[4096..] {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = (x & 0xff) as u8;
        }
        let source = BufferSource::new(data);
        let map = analyze(&source, 0, source.len(), &EntropyOptions::default()).unwrap();
        assert_eq!(map.blocks.len(), 2);
        assert_eq!(map.blocks[0].entropy, 0.0);
        assert!(map.blocks[1].entropy > 7.0);
        assert_eq!(map.zero_run_count, 1);
        assert!(map.high_run_count >= 1);
    }

    #[test]
    fn html_is_self_contained_and_escapes_label() {
        let source = BufferSource::new(vec![0u8; 4096]);
        let map = analyze(&source, 0, source.len(), &EntropyOptions::default()).unwrap();
        let html = render_html(&map, "<script>alert(1)</script>");
        assert!(html.contains("<svg"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>alert"));
    }

    #[test]
    fn block_size_and_window_are_respected() {
        let source = BufferSource::new(vec![7u8; 1000]);
        let options = EntropyOptions {
            block_size: 100,
            ..EntropyOptions::default()
        };
        let map = analyze(&source, 100, 500, &options).unwrap();
        assert_eq!(map.blocks.len(), 5);
        assert_eq!(map.blocks[0].offset, 100);
        assert_eq!(map.blocks[4].offset, 500);
        assert_eq!(map.window_length, 500);
    }
}
