//! Accuracy Report Generation

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use anyhow::Result;
use chrono::{DateTime, Utc};
use prettytable::{Table, row, format, Cell};
use serde::{Serialize, Deserialize};

use crate::{ToolResult};
use crate::runner::{FileRecoveryResult, MatchType};
use crate::corpus::{RecoveryState, CorpusImage, FilesystemType, DeletionScenario};

/// Precision, Recall, F1 metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrecisionRecallF1 {
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub total_ground_truth: usize,
    pub total_candidates: usize,
}

impl PrecisionRecallF1 {
    pub fn from_results(results: &[FileRecoveryResult]) -> Self {
        let tp = results.iter().filter(|r| r.match_type == MatchType::Exact).count();
        let fp = results.iter().filter(|r| r.match_type == MatchType::FalsePositive).count();
        let fn_ = results.iter().filter(|r| r.match_type == MatchType::Missed).count();
        let partial = results.iter().filter(|r| r.match_type == MatchType::Partial).count();

        // For precision/recall, we count Exact as TP, Partial as 0.5 TP
        let effective_tp = tp + (partial as f64 * 0.5) as usize;
        let total_predicted = tp + fp + partial;
        let total_actual = tp + fn_ + partial;

        let precision = if total_predicted > 0 {
            effective_tp as f64 / total_predicted as f64
        } else {
            0.0
        };

        let recall = if total_actual > 0 {
            effective_tp as f64 / total_actual as f64
        } else {
            0.0
        };

        let f1 = if precision + recall > 0.0 {
            2.0 * precision * recall / (precision + recall)
        } else {
            0.0
        };

        Self {
            precision,
            recall,
            f1,
            true_positives: tp,
            false_positives: fp,
            false_negatives: fn_,
            total_ground_truth: total_actual,
            total_candidates: total_predicted,
        }
    }

    pub fn format_pct(&self, value: f64) -> String {
        format!("{:.1}%", value * 100.0)
    }
}

/// Per-filesystem breakdown
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerFilesystemReport {
    pub filesystem: FilesystemType,
    pub scenarios: HashMap<DeletionScenario, PrecisionRecallF1>,
    pub overall: PrecisionRecallF1,
    pub total_images: usize,
}

/// Per-tool breakdown
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerToolReport {
    pub tool_name: String,
    pub by_filesystem: HashMap<FilesystemType, PrecisionRecallF1>,
    pub by_scenario: HashMap<DeletionScenario, PrecisionRecallF1>,
    pub overall: PrecisionRecallF1,
    pub avg_duration_ms: u64,
    pub total_images: usize,
}

/// Complete accuracy report
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccuracyReport {
    pub generated_at: DateTime<Utc>,
    pub relift_version: String,
    pub corpus_info: CorpusSummary,
    pub tool_reports: Vec<PerToolReport>,
    pub cross_tool_comparison: CrossToolComparison,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusSummary {
    pub total_images: usize,
    pub by_filesystem: HashMap<FilesystemType, usize>,
    pub by_scenario: HashMap<DeletionScenario, usize>,
    pub total_ground_truth_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossToolComparison {
    pub tools: Vec<String>,
    pub precision_table: Vec<Vec<String>>, // rows: tools, cols: filesystems
    pub recall_table: Vec<Vec<String>>,
    pub f1_table: Vec<Vec<String>>,
    pub duration_table: Vec<Vec<String>>,
}

impl AccuracyReport {
    /// Generate report from tool results and corpus images
    pub fn generate(
        tool_results: &[ToolResult],
        corpus_images: &[CorpusImage],
        relift_version: String,
    ) -> Self {
        let generated_at = Utc::now();

        // Corpus summary
        let mut by_fs = HashMap::new();
        let mut by_scenario = HashMap::new();
        let mut total_gt = 0;

        for img in corpus_images {
            *by_fs.entry(img.filesystem).or_insert(0) += 1;
            *by_scenario.entry(img.scenario).or_insert(0) += 1;
            total_gt += img.ground_truth.len();
        }

        let corpus_info = CorpusSummary {
            total_images: corpus_images.len(),
            by_filesystem: by_fs,
            by_scenario,
            total_ground_truth_files: total_gt,
        };

        // Group results by tool
        let mut tool_groups: HashMap<String, Vec<&ToolResult>> = HashMap::new();
        for r in tool_results {
            tool_groups.entry(r.tool_name.clone()).or_default().push(r);
        }

        let mut tool_reports = Vec::new();
        let mut all_tools = Vec::new();

        for (tool_name, results) in tool_groups {
            all_tools.push(tool_name.clone());

            let mut by_fs = HashMap::new();
            let mut by_scenario = HashMap::new();
            let mut all_results = Vec::new();
            let mut total_duration = 0u64;

            for r in &results {
                all_results.extend(r.file_results.iter().cloned());
                total_duration += r.duration_ms;

                // Group by filesystem (from corpus)
                if let Some(corpus) = corpus_images.iter().find(|c| c.id == r.corpus_image_id) {
                    let fs_results: Vec<_> = r.file_results.iter()
                        .filter(|fr| corpus.ground_truth.iter().any(|gt| gt.path == fr.ground_truth_path))
                        .cloned()
                        .collect();
                    if !fs_results.is_empty() {
                        let entry = by_fs.entry(corpus.filesystem).or_insert_with(Vec::new);
                        entry.extend(fs_results);
                    }

                    let scenario_results: Vec<_> = r.file_results.iter()
                        .filter(|fr| corpus.ground_truth.iter().any(|gt| gt.path == fr.ground_truth_path))
                        .cloned()
                        .collect();
                    if !scenario_results.is_empty() {
                        let entry = by_scenario.entry(corpus.scenario).or_insert_with(Vec::new);
                        entry.extend(scenario_results);
                    }
                }
            }

            let overall = PrecisionRecallF1::from_results(&all_results);

            let mut fs_reports = HashMap::new();
            for (fs, results) in by_fs {
                fs_reports.insert(fs, PrecisionRecallF1::from_results(&results));
            }

            let mut scenario_reports = HashMap::new();
            for (sc, results) in by_scenario {
                scenario_reports.insert(sc, PrecisionRecallF1::from_results(&results));
            }

            tool_reports.push(PerToolReport {
                tool_name,
                by_filesystem: fs_reports,
                by_scenario: scenario_reports,
                overall,
                avg_duration_ms: if results.is_empty() { 0 } else { total_duration / results.len() as u64 },
                total_images: results.len(),
            });
        }

        // Cross-tool comparison
        let filesystems = FilesystemType::all();
        let scenarios = DeletionScenario::all();

        let mut precision_table = Vec::new();
        let mut recall_table = Vec::new();
        let mut f1_table = Vec::new();
        let mut duration_table = Vec::new();

        for tool_report in &tool_reports {
            let mut prec_row = vec![tool_report.tool_name.clone()];
            let mut rec_row = vec![tool_report.tool_name.clone()];
            let mut f1_row = vec![tool_report.tool_name.clone()];
            let mut dur_row = vec![tool_report.tool_name.clone()];

            for fs in &filesystems {
                if let Some(prf) = tool_report.by_filesystem.get(fs) {
                    prec_row.push(format!("{:.1}%", prf.precision * 100.0));
                    rec_row.push(format!("{:.1}%", prf.recall * 100.0));
                    f1_row.push(format!("{:.1}%", prf.f1 * 100.0));
                } else {
                    prec_row.push("N/A".to_string());
                    rec_row.push("N/A".to_string());
                    f1_row.push("N/A".to_string());
                }
            }
            dur_row.push(format!("{}ms", tool_report.avg_duration_ms));

            precision_table.push(prec_row);
            recall_table.push(rec_row);
            f1_table.push(f1_row);
            duration_table.push(dur_row);
        }

        let cross_tool_comparison = CrossToolComparison {
            tools: all_tools,
            precision_table,
            recall_table,
            f1_table,
            duration_table,
        };

        Self {
            generated_at,
            relift_version,
            corpus_info,
            tool_reports,
            cross_tool_comparison,
            notes: vec![
                "All validation against deterministic synthetic fixtures".to_string(),
                "No physical media tested".to_string(),
                "Precision/Recall weighted: Exact=1.0, Partial=0.5".to_string(),
            ],
        }
    }

    /// Write JSON report
    pub fn write_json(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
    }

    /// Write human-readable text report
    pub fn write_text(&self, path: &Path) -> Result<()> {
        let mut output = String::new();

        output.push_str(&format!("Relift Accuracy Report\n"));
        output.push_str(&format!("========================\n\n"));
        output.push_str(&format!("Generated: {}\n", self.generated_at.format("%Y-%m-%d %H:%M:%S UTC")));
        output.push_str(&format!("Relift Version: {}\n\n", self.relift_version));

        output.push_str(&format!("Corpus Summary\n"));
        output.push_str(&format!("--------------\n"));
        output.push_str(&format!("Total Images: {}\n", self.corpus_info.total_images));
        output.push_str(&format!("Total Ground Truth Files: {}\n", self.corpus_info.total_ground_truth_files));
        output.push_str(&format!("By Filesystem: {:?}\n", self.corpus_info.by_filesystem));
        output.push_str(&format!("By Scenario: {:?}\n\n", self.corpus_info.by_scenario));

        // Per-tool overall
        output.push_str(&format!("Per-Tool Overall Metrics\n"));
        output.push_str(&format!("------------------------\n"));
        let mut table = Table::new();
        table.set_format(*format::consts::FORMAT_BOX_CHARS);
        table.add_row(row!["Tool", "Precision", "Recall", "F1", "TP", "FP", "FN", "Images", "Avg Duration"]);

        for tr in &self.tool_reports {
            let o = &tr.overall;
            table.add_row(row![
                tr.tool_name,
                format!("{:.1}%", o.precision * 100.0),
                format!("{:.1}%", o.recall * 100.0),
                format!("{:.1}%", o.f1 * 100.0),
                o.true_positives,
                o.false_positives,
                o.false_negatives,
                tr.total_images,
                format!("{}ms", tr.avg_duration_ms)
            ]);
        }
        output.push_str(&table.to_string());
        output.push_str("\n\n");

        // Per-filesystem breakdown
        output.push_str(&format!("Per-Filesystem Breakdown\n"));
        output.push_str(&format!("------------------------\n"));
        for tr in &self.tool_reports {
            output.push_str(&format!("\n{}:\n", tr.tool_name));
            let mut table = Table::new();
            table.set_format(*format::consts::FORMAT_BOX_CHARS);
            table.add_row(row!["Filesystem", "Precision", "Recall", "F1", "TP", "FP", "FN"]);

            for fs in FilesystemType::all() {
                if let Some(prf) = tr.by_filesystem.get(&fs) {
                    table.add_row(row![
                        fs.name(),
                        format!("{:.1}%", prf.precision * 100.0),
                        format!("{:.1}%", prf.recall * 100.0),
                        format!("{:.1}%", prf.f1 * 100.0),
                        prf.true_positives,
                        prf.false_positives,
                        prf.false_negatives,
                    ]);
                }
            }
            output.push_str(&table.to_string());
        }
        output.push_str("\n\n");

        // Per-scenario breakdown
        output.push_str(&format!("Per-Scenario Breakdown\n"));
        output.push_str(&format!("----------------------\n"));
        for tr in &self.tool_reports {
            output.push_str(&format!("\n{}:\n", tr.tool_name));
            let mut table = Table::new();
            table.set_format(*format::consts::FORMAT_BOX_CHARS);
            table.add_row(row!["Scenario", "Precision", "Recall", "F1", "TP", "FP", "FN"]);

            for sc in DeletionScenario::all() {
                if let Some(prf) = tr.by_scenario.get(&sc) {
                    table.add_row(row![
                        scenario_name(sc),
                        format!("{:.1}%", prf.precision * 100.0),
                        format!("{:.1}%", prf.recall * 100.0),
                        format!("{:.1}%", prf.f1 * 100.0),
                        prf.true_positives,
                        prf.false_positives,
                        prf.false_negatives,
                    ]);
                }
            }
            output.push_str(&table.to_string());
        }
        output.push_str("\n\n");

        // Cross-tool comparison
        output.push_str(&format!("Cross-Tool Comparison: Precision by Filesystem\n"));
        output.push_str(&format!("----------------------------------------------\n"));
        let mut table = Table::new();
        table.set_format(*format::consts::FORMAT_BOX_CHARS);
        let mut header = vec!["Tool"];
        for fs in FilesystemType::all() {
            header.push(fs.name());
        }
        table.add_row(header.into_iter().map(Cell::new).collect());
        for row_data in &self.cross_tool_comparison.precision_table {
            table.add_row(row_data.iter().map(|s| Cell::new(s.as_str())).collect());
        }
        output.push_str(&table.to_string());
        output.push_str("\n\n");

        output.push_str(&format!("Cross-Tool Comparison: Recall by Filesystem\n"));
        output.push_str(&format!("-------------------------------------------\n"));
        let mut table = Table::new();
        table.set_format(*format::consts::FORMAT_BOX_CHARS);
        let mut header = vec!["Tool"];
        for fs in FilesystemType::all() {
            header.push(fs.name());
        }
        table.add_row(header.into_iter().map(Cell::new).collect());
        for row_data in &self.cross_tool_comparison.recall_table {
            table.add_row(row_data.iter().map(|s| Cell::new(s.as_str())).collect());
        }
        output.push_str(&table.to_string());
        output.push_str("\n\n");

        output.push_str(&format!("Cross-Tool Comparison: F1 by Filesystem\n"));
        output.push_str(&format!("---------------------------------------\n"));
        let mut table = Table::new();
        table.set_format(*format::consts::FORMAT_BOX_CHARS);
        let mut header = vec!["Tool"];
        for fs in FilesystemType::all() {
            header.push(fs.name());
        }
        table.add_row(header.into_iter().map(Cell::new).collect());
        for row_data in &self.cross_tool_comparison.f1_table {
            table.add_row(row_data.iter().map(|s| Cell::new(s.as_str())).collect());
        }
        output.push_str(&table.to_string());
        output.push_str("\n\n");

        output.push_str(&format!("Notes\n"));
        output.push_str(&format!("-----\n"));
        for note in &self.notes {
            output.push_str(&format!("- {}\n", note));
        }

        fs::write(path, output)?;
        Ok(())
    }

    /// Write CSV summary for spreadsheet analysis
    pub fn write_csv(&self, path: &Path) -> Result<()> {
        let mut wtr = csv::Writer::from_path(path)?;

        // Tool overall metrics
        wtr.write_record(&["Tool", "Precision", "Recall", "F1", "TP", "FP", "FN", "Images", "AvgDurationMs"])?;
        for tr in &self.tool_reports {
            let o = &tr.overall;
            wtr.write_record(&[
                &tr.tool_name,
                &format!("{:.4}", o.precision),
                &format!("{:.4}", o.recall),
                &format!("{:.4}", o.f1),
                &o.true_positives.to_string(),
                &o.false_positives.to_string(),
                &o.false_negatives.to_string(),
                &tr.total_images.to_string(),
                &tr.avg_duration_ms.to_string(),
            ])?;
        }

        wtr.flush()?;
        Ok(())
    }
}

fn scenario_name(s: DeletionScenario) -> &'static str {
    match s {
        DeletionScenario::SimpleDelete => "SimpleDelete",
        DeletionScenario::DirectoryDelete => "DirectoryDelete",
        DeletionScenario::QuickFormat => "QuickFormat",
        DeletionScenario::PartialOverwrite => "PartialOverwrite",
        DeletionScenario::TrimZeroed => "TrimZeroed",
        DeletionScenario::FragmentedFiles => "FragmentedFiles",
    }
}

/// Write HTML report with interactive tables
pub fn write_html_report(report: &AccuracyReport, path: &Path) -> Result<()> {
    let html = format!(r#"<!DOCTYPE html>
<html>
<head>
    <title>Relift Accuracy Report - {}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 40px; line-height: 1.6; }}
        h1, h2, h3 {{ color: #1a1a2e; }}
        table {{ border-collapse: collapse; width: 100%; margin: 20px 0; font-size: 14px; }}
        th, td {{ border: 1px solid #ddd; padding: 8px 12px; text-align: right; }}
        th {{ background-color: #1a1a2e; color: white; text-align: center; }}
        tr:nth-child(even) {{ background-color: #f9f9f9; }}
        tr:hover {{ background-color: #f0f0f0; }}
        .tool-name {{ text-align: left; font-weight: bold; }}
        .metric-good {{ color: #2e7d32; font-weight: bold; }}
        .metric-ok {{ color: #f57f17; font-weight: bold; }}
        .metric-bad {{ color: #c62828; font-weight: bold; }}
        .summary-box {{ background: #f5f5f5; border-radius: 8px; padding: 20px; margin: 20px 0; }}
        .note {{ color: #666; font-size: 13px; }}
    </style>
</head>
<body>
    <h1>Relift Accuracy Report</h1>
    <div class="summary-box">
        <strong>Generated:</strong> {} UTC<br>
        <strong>Relift Version:</strong> {}<br>
        <strong>Corpus Images:</strong> {}<br>
        <strong>Ground Truth Files:</strong> {}
    </div>

    <h2>Per-Tool Overall Metrics</h2>
    <table>
        <thead><tr><th>Tool</th><th>Precision</th><th>Recall</th><th>F1</th><th>TP</th><th>FP</th><th>FN</th><th>Images</th><th>Avg Duration</th></tr></thead>
        <tbody>
            {}
        </tbody>
    </table>

    <h2>Per-Filesystem Breakdown</h2>
    {}

    <h2>Per-Scenario Breakdown</h2>
    {}

    <h2>Cross-Tool Comparison</h2>
    <h3>Precision by Filesystem</h3>
    <table>
        <thead><tr><th>Tool</th>{}</tr></thead>
        <tbody>
            {}
        </tbody>
    </table>

    <h3>Recall by Filesystem</h3>
    <table>
        <thead><tr><th>Tool</th>{}</tr></thead>
        <tbody>
            {}
        </tbody>
    </table>

    <h3>F1 by Filesystem</h3>
    <table>
        <thead><tr><th>Tool</th>{}</tr></thead>
        <tbody>
            {}
        </tbody>
    </table>

    <div class="note">
        <h3>Notes</h3>
        <ul>
            {}
        </ul>
    </div>
</body>
</html>"#,
        report.generated_at.format("%Y-%m-%d"),
        report.generated_at.format("%Y-%m-%d %H:%M:%S"),
        report.relift_version,
        report.corpus_info.total_images,
        report.corpus_info.total_ground_truth_files,
        // Tool overall rows
        report.tool_reports.iter().map(|tr| {
            let o = &tr.overall;
            let prec_class = if o.precision >= 0.9 { "metric-good" } else if o.precision >= 0.7 { "metric-ok" } else { "metric-bad" };
            let rec_class = if o.recall >= 0.9 { "metric-good" } else if o.recall >= 0.7 { "metric-ok" } else { "metric-bad" };
            let f1_class = if o.f1 >= 0.9 { "metric-good" } else if o.f1 >= 0.7 { "metric-ok" } else { "metric-bad" };
            format!("<tr><td class='tool-name'>{}</td><td class='{}'>{:.1}%</td><td class='{}'>{:.1}%</td><td class='{}'>{:.1}%</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}ms</td></tr>",
                tr.tool_name,
                prec_class, o.precision * 100.0,
                rec_class, o.recall * 100.0,
                f1_class, o.f1 * 100.0,
                o.true_positives, o.false_positives, o.false_negatives,
                tr.total_images, tr.avg_duration_ms)
        }).collect::<Vec<_>>().join("\n"),
        // Per-filesystem breakdown
        report.tool_reports.iter().map(|tr| {
            let mut s = format!("<h3>{}</h3><table><thead><tr><th>Filesystem</th><th>Precision</th><th>Recall</th><th>F1</th><th>TP</th><th>FP</th><th>FN</th></tr></thead><tbody>", tr.tool_name);
            for fs in FilesystemType::all() {
                if let Some(prf) = tr.by_filesystem.get(&fs) {
                    let prec_class = if prf.precision >= 0.9 { "metric-good" } else if prf.precision >= 0.7 { "metric-ok" } else { "metric-bad" };
                    let rec_class = if prf.recall >= 0.9 { "metric-good" } else if prf.recall >= 0.7 { "metric-ok" } else { "metric-bad" };
                    let f1_class = if prf.f1 >= 0.9 { "metric-good" } else if prf.f1 >= 0.7 { "metric-ok" } else { "metric-bad" };
                    s.push_str(&format!("<tr><td class='tool-name'>{}</td><td class='{}'>{:.1}%</td><td class='{}'>{:.1}%</td><td class='{}'>{:.1}%</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        fs.name(), prec_class, prf.precision * 100.0, rec_class, prf.recall * 100.0, f1_class, prf.f1 * 100.0, prf.true_positives, prf.false_positives, prf.false_negatives));
                }
            }
            s.push_str("</tbody></table>");
            s
        }).collect::<Vec<_>>().join("\n"),
        // Per-scenario breakdown
        report.tool_reports.iter().map(|tr| {
            let mut s = format!("<h3>{}</h3><table><thead><tr><th>Scenario</th><th>Precision</th><th>Recall</th><th>F1</th><th>TP</th><th>FP</th><th>FN</th></tr></thead><tbody>", tr.tool_name);
            for sc in DeletionScenario::all() {
                if let Some(prf) = tr.by_scenario.get(&sc) {
                    let prec_class = if prf.precision >= 0.9 { "metric-good" } else if prf.precision >= 0.7 { "metric-ok" } else { "metric-bad" };
                    let rec_class = if prf.recall >= 0.9 { "metric-good" } else if prf.recall >= 0.7 { "metric-ok" } else { "metric-bad" };
                    let f1_class = if prf.f1 >= 0.9 { "metric-good" } else if prf.f1 >= 0.7 { "metric-ok" } else { "metric-bad" };
                    s.push_str(&format!("<tr><td class='tool-name'>{}</td><td class='{}'>{:.1}%</td><td class='{}'>{:.1}%</td><td class='{}'>{:.1}%</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        scenario_name(sc), prec_class, prf.precision * 100.0, rec_class, prf.recall * 100.0, f1_class, prf.f1 * 100.0, prf.true_positives, prf.false_positives, prf.false_negatives));
                }
            }
            s.push_str("</tbody></table>");
            s
        }).collect::<Vec<_>>().join("\n"),
        // Cross-tool headers
        FilesystemType::all().iter().map(|fs| format!("<th>{}</th>", fs.name())).collect::<Vec<_>>().join(""),
        // Cross-tool precision rows
        report.cross_tool_comparison.precision_table.iter().map(|row| {
            let mut s = format!("<tr><td class='tool-name'>{}</td>", row[0]);
            for val in &row[1..] {
                s.push_str(&format!("<td>{}</td>", val));
            }
            s.push_str("</tr>");
            s
        }).collect::<Vec<_>>().join("\n"),
        // Cross-tool recall headers/rows
        FilesystemType::all().iter().map(|fs| format!("<th>{}</th>", fs.name())).collect::<Vec<_>>().join(""),
        report.cross_tool_comparison.recall_table.iter().map(|row| {
            let mut s = format!("<tr><td class='tool-name'>{}</td>", row[0]);
            for val in &row[1..] {
                s.push_str(&format!("<td>{}</td>", val));
            }
            s.push_str("</tr>");
            s
        }).collect::<Vec<_>>().join("\n"),
        // Cross-tool F1 headers/rows
        FilesystemType::all().iter().map(|fs| format!("<th>{}</th>", fs.name())).collect::<Vec<_>>().join(""),
        report.cross_tool_comparison.f1_table.iter().map(|row| {
            let mut s = format!("<tr><td class='tool-name'>{}</td>", row[0]);
            for val in &row[1..] {
                s.push_str(&format!("<td>{}</td>", val));
            }
            s.push_str("</tr>");
            s
        }).collect::<Vec<_>>().join("\n"),
        // Notes
        report.notes.iter().map(|n| format!("<li>{}</li>", n)).collect::<Vec<_>>().join("\n")
    );

    fs::write(path, html)?;
    Ok(())
}