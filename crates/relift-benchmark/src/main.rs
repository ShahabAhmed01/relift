//! Relift Benchmark CLI
//!
//! Builds a validation corpus and runs accuracy benchmarks against Relift
//! and optionally other file-recovery tools (PhotoRec and TSK).

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use relift_benchmark::report::write_atomic;
use relift_benchmark::{
    AccuracyReport, BenchmarkRunner, CorpusBuilder, CorpusImage, DeletionScenario, FilesystemType,
    ToolResult,
};

#[derive(Parser)]
#[command(
    name = "relift-benchmark",
    version,
    about = "Relift accuracy benchmark and corpus generator",
    long_about = "Generates synthetic disk images with known ground truth and runs recovery accuracy benchmarks."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate corpus images
    Generate(GenerateArgs),
    /// Run benchmark on existing corpus
    Run(RunArgs),
    /// Generate report from previous run
    Report(ReportArgs),
    /// Full pipeline: generate + run + report
    Full(FullArgs),
    /// Run the independent fragmented-file corpus and write its raw evidence.
    Fragments(FragmentsArgs),
}

#[derive(Parser)]
struct GenerateArgs {
    /// Output directory for corpus images and metadata
    #[arg(long, default_value = "./corpus")]
    output: PathBuf,

    /// Filesystems to generate (default: all)
    #[arg(long, value_delimiter = ',', value_enum)]
    filesystems: Option<Vec<FilesystemArg>>,

    /// Scenarios to generate (default: all)
    #[arg(long, value_delimiter = ',', value_enum)]
    scenarios: Option<Vec<ScenarioArg>>,

    /// Number of seeds per filesystem/scenario combination
    #[arg(long, default_value = "3")]
    seeds: usize,

    /// List available filesystems and scenarios
    #[arg(long)]
    list: bool,
}

#[derive(Parser)]
struct RunArgs {
    /// Corpus directory (with index.json)
    #[arg(long, default_value = "./corpus")]
    corpus: PathBuf,

    /// Output directory for results
    #[arg(long, default_value = "./benchmark_results")]
    output: PathBuf,

    /// Path to Relift binary (uses API if not provided)
    #[arg(long)]
    relift: Option<PathBuf>,

    /// Path to PhotoRec binary
    #[arg(long)]
    photorec: Option<PathBuf>,

    /// Path to tsk_recover binary
    #[arg(long)]
    tsk: Option<PathBuf>,

    /// Only run on specific image IDs (comma-separated)
    #[arg(long, value_delimiter = ',')]
    images: Option<Vec<String>>,
}

#[derive(Parser)]
struct ReportArgs {
    /// Results directory (with tool_results.json)
    #[arg(long, default_value = "./benchmark_results")]
    results: PathBuf,

    /// Corpus directory (for metadata)
    #[arg(long, default_value = "./corpus")]
    corpus: PathBuf,

    /// Output format
    #[arg(long, value_enum, default_value = "all")]
    format: ReportFormat,

    /// Output directory for reports
    #[arg(long, default_value = "./benchmark_reports")]
    output: PathBuf,
}

#[derive(Parser)]
struct FullArgs {
    /// Output base directory
    #[arg(long, default_value = "./benchmark_full")]
    output: PathBuf,

    /// Path to Relift binary
    #[arg(long)]
    relift: Option<PathBuf>,

    /// Path to PhotoRec binary
    #[arg(long)]
    photorec: Option<PathBuf>,

    /// Path to tsk_recover binary
    #[arg(long)]
    tsk: Option<PathBuf>,

    /// Seeds per combination
    #[arg(long, default_value = "2")]
    seeds: usize,
}

#[derive(Parser)]
struct FragmentsArgs {
    /// New or empty directory for images, originals, manifests, and the report
    #[arg(long, default_value = "./fragment-benchmark")]
    output: PathBuf,

    /// Carver worker threads used for each case (also exercises jobs=2 when set)
    #[arg(long, default_value_t = 1)]
    jobs: usize,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum, Debug)]
enum FilesystemArg {
    Fat32,
    ExFat,
    Ntfs,
    Ext4,
    HfsPlus,
    Apfs,
}

impl From<FilesystemArg> for FilesystemType {
    fn from(v: FilesystemArg) -> Self {
        match v {
            FilesystemArg::Fat32 => FilesystemType::Fat32,
            FilesystemArg::ExFat => FilesystemType::ExFat,
            FilesystemArg::Ntfs => FilesystemType::Ntfs,
            FilesystemArg::Ext4 => FilesystemType::Ext4,
            FilesystemArg::HfsPlus => FilesystemType::HfsPlus,
            FilesystemArg::Apfs => FilesystemType::Apfs,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum, Debug)]
enum ScenarioArg {
    Simple,
    Dir,
    Quickfmt,
    Partial,
    Trim,
    Frag,
}

impl From<ScenarioArg> for DeletionScenario {
    fn from(v: ScenarioArg) -> Self {
        match v {
            ScenarioArg::Simple => DeletionScenario::SimpleDelete,
            ScenarioArg::Dir => DeletionScenario::DirectoryDelete,
            ScenarioArg::Quickfmt => DeletionScenario::QuickFormat,
            ScenarioArg::Partial => DeletionScenario::PartialOverwrite,
            ScenarioArg::Trim => DeletionScenario::TrimZeroed,
            ScenarioArg::Frag => DeletionScenario::FragmentedFiles,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum, Debug)]
enum ReportFormat {
    Json,
    Text,
    Csv,
    Html,
    All,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Generate(args) => generate_corpus(args),
        Command::Run(args) => run_benchmark(args),
        Command::Report(args) => generate_report(args),
        Command::Full(args) => run_full_pipeline(args),
        Command::Fragments(args) => {
            let report = relift_benchmark::fragments::run_and_write(&args.output, args.jobs)?;
            println!("Fragment benchmark: {}", args.output.display());
            println!(
                "exact={} partial={} missed={} duplicates={} unexpected={} candidates={}",
                report.totals.exact_matches,
                report.totals.partial_matches,
                report.totals.missed_files,
                report.totals.duplicate_matches,
                report.totals.unexpected_outputs,
                report.totals.candidates
            );
            Ok(())
        }
    }
}

fn generate_corpus(args: GenerateArgs) -> Result<()> {
    if args.list {
        println!("Available filesystems:");
        for fs in FilesystemType::all() {
            println!("  {}", fs.name());
        }
        println!("\nAvailable scenarios:");
        for sc in DeletionScenario::all() {
            println!("  {}", scenario_name(sc));
        }
        return Ok(());
    }

    let builder = CorpusBuilder::new(&args.output)?;

    let filesystems = args
        .filesystems
        .map(|v| v.into_iter().map(Into::into).collect())
        .unwrap_or_else(FilesystemType::all);
    let scenarios = args
        .scenarios
        .map(|v| v.into_iter().map(Into::into).collect())
        .unwrap_or_else(DeletionScenario::all);

    println!(
        "Generating corpus: {} filesystems × {} scenarios × {} seeds",
        filesystems.len(),
        scenarios.len(),
        args.seeds
    );

    let mut all_images = Vec::new();
    for fs in filesystems {
        for sc in &scenarios {
            for seed in 0..args.seeds {
                let seed_val = (fs as u64) * 1000 + (*sc as u64) * 100 + seed as u64;
                if !fs.supports_scenario(*sc) {
                    println!(
                        "  SKIP {}-{}-{}: not modeled",
                        fs.name(),
                        scenario_name(*sc),
                        seed
                    );
                    continue;
                }
                let img = builder.generate_image(fs, *sc, seed_val).with_context(|| {
                    format!(
                        "generate supported case {}-{}-{}",
                        fs.name(),
                        scenario_name(*sc),
                        seed
                    )
                })?;
                println!("  ✓ {}", img.id);
                all_images.push(img);
            }
        }
    }

    // Write corpus index
    let index_path = args.output.join("corpus_index.json");
    let json = serde_json::to_string_pretty(&all_images)?;
    std::fs::write(&index_path, json)?;
    println!("\nCorpus index written to: {}", index_path.display());
    println!("Total images: {}", all_images.len());

    Ok(())
}

fn run_benchmark(args: RunArgs) -> Result<()> {
    // Load corpus index
    let index_path = args.corpus.join("corpus_index.json");
    let index_json = std::fs::read_to_string(&index_path).context("read corpus index")?;
    let mut corpus_images: Vec<CorpusImage> =
        serde_json::from_str(&index_json).context("parse corpus index")?;
    resolve_corpus_paths(&args.corpus, &mut corpus_images);

    // Filter images if specified
    let corpus_images: Vec<_> = if let Some(image_ids) = args.images {
        corpus_images
            .into_iter()
            .filter(|img| image_ids.contains(&img.id))
            .collect()
    } else {
        corpus_images
    };

    println!("Running benchmark on {} images", corpus_images.len());

    // Setup runner
    let runner = BenchmarkRunner::new(args.relift, args.photorec, args.tsk, &args.output)?;

    let mut all_results = Vec::new();

    for corpus in &corpus_images {
        println!("\n=== {} ===", corpus.id);
        let results = runner.run_all_tools(corpus)?;

        for result in &results {
            print_tool_result(result);
        }
        all_results.extend(results);
    }

    // Save raw results
    let results_path = args.output.join("tool_results.json");
    let json = serde_json::to_string_pretty(&all_results)?;
    write_atomic(&results_path, json.as_bytes()).context("write raw tool results")?;
    println!("\nRaw results written to: {}", results_path.display());

    // Generate report
    let report = AccuracyReport::generate(
        &all_results,
        &corpus_images,
        env!("CARGO_PKG_VERSION").to_string(),
    );

    std::fs::create_dir_all(args.output.join("reports"))?;
    report.write_json(&args.output.join("reports/accuracy_report.json"))?;
    report.write_text(&args.output.join("reports/accuracy_report.txt"))?;
    report.write_csv(&args.output.join("reports/accuracy_summary.csv"))?;
    relift_benchmark::report::write_html_report(
        &report,
        &args.output.join("reports/accuracy_report.html"),
    )?;

    println!(
        "Reports written to: {}",
        args.output.join("reports").display()
    );

    Ok(())
}

fn generate_report(args: ReportArgs) -> Result<()> {
    // Load results
    let results_path = args.results.join("tool_results.json");
    let results_json = std::fs::read_to_string(&results_path).context("read tool results")?;
    let tool_results: Vec<ToolResult> =
        serde_json::from_str(&results_json).context("parse tool results")?;

    // Load corpus
    let index_path = args.corpus.join("corpus_index.json");
    let index_json = std::fs::read_to_string(&index_path).context("read corpus index")?;
    let mut corpus_images: Vec<CorpusImage> =
        serde_json::from_str(&index_json).context("parse corpus index")?;
    resolve_corpus_paths(&args.corpus, &mut corpus_images);

    let report = AccuracyReport::generate(
        &tool_results,
        &corpus_images,
        env!("CARGO_PKG_VERSION").to_string(),
    );

    std::fs::create_dir_all(&args.output)?;

    match args.format {
        ReportFormat::Json => report.write_json(&args.output.join("accuracy_report.json"))?,
        ReportFormat::Text => report.write_text(&args.output.join("accuracy_report.txt"))?,
        ReportFormat::Csv => report.write_csv(&args.output.join("accuracy_summary.csv"))?,
        ReportFormat::Html => relift_benchmark::report::write_html_report(
            &report,
            &args.output.join("accuracy_report.html"),
        )?,
        ReportFormat::All => {
            report.write_json(&args.output.join("accuracy_report.json"))?;
            report.write_text(&args.output.join("accuracy_report.txt"))?;
            report.write_csv(&args.output.join("accuracy_summary.csv"))?;
            relift_benchmark::report::write_html_report(
                &report,
                &args.output.join("accuracy_report.html"),
            )?;
        }
    }

    println!("Reports written to: {}", args.output.display());
    Ok(())
}

fn print_tool_result(result: &ToolResult) {
    let status = if result.timed_out {
        "TIMEOUT"
    } else if result.success {
        "OK"
    } else {
        "FAILED"
    };
    println!(
        "  {} [{status}]: {} candidates, {} exact, {} partial, {} unusable, {} FP, {} missed ({}ms)",
        result.tool_name,
        result.candidates_found,
        result.exact_matches,
        result.partial_matches,
        result.unusable_matches,
        result.false_positives,
        result.missed_files,
        result.duration_ms
    );
    if let Some(error) = &result.error {
        println!("    {error}");
    }
}

fn resolve_corpus_paths(corpus_dir: &std::path::Path, images: &mut [CorpusImage]) {
    for image in images {
        if image.image_path.is_absolute() {
            continue;
        }
        let portable = image
            .image_path
            .file_name()
            .map(|name| corpus_dir.join(name));
        if let Some(portable) = portable {
            if portable.exists() || !image.image_path.exists() {
                image.image_path = portable;
            }
        }
    }
}

fn run_full_pipeline(args: FullArgs) -> Result<()> {
    println!("=== Phase 1: Generate Corpus ===");
    let corpus_dir = args.output.join("corpus");
    let builder = CorpusBuilder::new(&corpus_dir)?;

    let mut all_images = Vec::new();
    for fs in FilesystemType::all() {
        for sc in DeletionScenario::all() {
            for seed in 0..args.seeds {
                let seed_val = (fs as u64) * 1000 + (sc as u64) * 100 + seed as u64;
                if !fs.supports_scenario(sc) {
                    println!(
                        "  SKIP {}-{}-{}: not modeled",
                        fs.name(),
                        scenario_name(sc),
                        seed
                    );
                    continue;
                }
                let img = builder.generate_image(fs, sc, seed_val).with_context(|| {
                    format!(
                        "generate supported case {}-{}-{}",
                        fs.name(),
                        scenario_name(sc),
                        seed
                    )
                })?;
                println!("  ✓ {}", img.id);
                all_images.push(img);
            }
        }
    }

    println!("\n=== Phase 2: Run Benchmark ===");
    let results_dir = args.output.join("results");
    let runner = BenchmarkRunner::new(args.relift, args.photorec, args.tsk, &results_dir)?;

    let mut all_results = Vec::new();
    for corpus in &all_images {
        println!("\n=== {} ===", corpus.id);
        let results = runner.run_all_tools(corpus)?;

        for result in &results {
            print_tool_result(result);
        }
        all_results.extend(results);
    }

    // Save raw results
    let results_path = results_dir.join("tool_results.json");
    let json = serde_json::to_string_pretty(&all_results)?;
    write_atomic(&results_path, json.as_bytes()).context("write raw tool results")?;

    println!("\n=== Phase 3: Generate Reports ===");
    let reports_dir = args.output.join("reports");
    std::fs::create_dir_all(&reports_dir)?;

    let report = AccuracyReport::generate(
        &all_results,
        &all_images,
        env!("CARGO_PKG_VERSION").to_string(),
    );
    report.write_json(&reports_dir.join("accuracy_report.json"))?;
    report.write_text(&reports_dir.join("accuracy_report.txt"))?;
    report.write_csv(&reports_dir.join("accuracy_summary.csv"))?;
    relift_benchmark::report::write_html_report(
        &report,
        &reports_dir.join("accuracy_report.html"),
    )?;

    println!("\n=== Complete ===");
    println!("Corpus: {}", corpus_dir.display());
    println!("Results: {}", results_dir.display());
    println!("Reports: {}", reports_dir.display());

    Ok(())
}

fn scenario_name(s: DeletionScenario) -> &'static str {
    match s {
        DeletionScenario::SimpleDelete => "simple",
        DeletionScenario::DirectoryDelete => "dir",
        DeletionScenario::QuickFormat => "quickfmt",
        DeletionScenario::PartialOverwrite => "partial",
        DeletionScenario::TrimZeroed => "trim",
        DeletionScenario::FragmentedFiles => "frag",
    }
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::Parser;

    #[test]
    fn ddrescue_is_not_accepted_as_a_file_recovery_tool() {
        let parsed = Cli::try_parse_from(["relift-benchmark", "run", "--ddrescue", "ddrescue"]);
        assert!(parsed.is_err());
    }
}
