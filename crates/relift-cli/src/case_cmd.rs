//! Session case-journal command implementation.

use std::io::Write;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use relift_core::case::CaseJournal;
use relift_core::session::load_header;
use serde_json::json;

use crate::{print_json, EXIT_OK};

#[derive(Debug, Args)]
pub struct CaseArgs {
    #[command(subcommand)]
    action: CaseAction,
}

#[derive(Debug, Subcommand)]
enum CaseAction {
    /// Create a case journal with its durable genesis event.
    Init {
        session: PathBuf,
        #[arg(long, default_value = "operator")]
        actor: String,
    },
    /// Show tags, decisions, and the most recent events.
    Show {
        session: PathBuf,
        /// Maximum recent events to display (1-1000).
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Append an examiner note.
    Note {
        session: PathBuf,
        text: String,
        #[arg(long, default_value = "operator")]
        actor: String,
    },
    /// Add or remove a case tag.
    Tag {
        session: PathBuf,
        tag: String,
        #[arg(long)]
        remove: bool,
        #[arg(long, default_value = "operator")]
        actor: String,
    },
    /// Record a review decision for an existing candidate.
    Review {
        session: PathBuf,
        #[arg(long)]
        id: u64,
        #[arg(long)]
        decision: String,
        #[arg(long)]
        rationale: String,
        #[arg(long, default_value = "operator")]
        actor: String,
    },
    /// Verify sequence, links, and every event hash.
    Verify { session: PathBuf },
    /// Export the complete verified journal as JSON.
    Export {
        session: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

pub fn run(args: CaseArgs, json_output: bool) -> anyhow::Result<u8> {
    match args.action {
        CaseAction::Init { session, actor } => {
            let journal = CaseJournal::create(&session, &actor)?;
            print_result(
                json_output,
                &journal,
                1,
                &format!("Created case journal for {}", journal.session_id),
            )
        }
        CaseAction::Show { session, limit } => {
            let journal = CaseJournal::open(&session)?;
            print_result(json_output, &journal, limit.clamp(1, 1000), "Case journal")
        }
        CaseAction::Note {
            session,
            text,
            actor,
        } => {
            let mut journal = CaseJournal::open(&session)?;
            let event = journal.note(&session, &actor, &text)?;
            print_mutation(json_output, &journal, &event.hash, "Note appended")
        }
        CaseAction::Tag {
            session,
            tag,
            remove,
            actor,
        } => {
            let mut journal = CaseJournal::open(&session)?;
            let event = if remove {
                journal.remove_tag(&session, &actor, &tag)?
            } else {
                journal.add_tag(&session, &actor, &tag)?
            };
            print_mutation(json_output, &journal, &event.hash, "Tag event appended")
        }
        CaseAction::Review {
            session,
            id,
            decision,
            rationale,
            actor,
        } => {
            let mut journal = CaseJournal::open(&session)?;
            let event = journal.review(&session, &actor, id, &decision, &rationale)?;
            print_mutation(
                json_output,
                &journal,
                &event.hash,
                "Review decision appended",
            )
        }
        CaseAction::Verify { session } => {
            let journal = CaseJournal::open(&session)?;
            if json_output {
                print_json(&json!({
                    "session_id": journal.session_id,
                    "valid": true,
                    "event_count": journal.events.len(),
                    "head_hash": journal.head_hash(),
                    "note": "SHA-256 links are tamper-evident, not a signature or certified chain of custody",
                }))?;
            } else {
                println!(
                    "valid: {} events, head {}",
                    journal.events.len(),
                    journal.head_hash()
                );
                println!("note: tamper-evident history, not a certified chain of custody");
            }
            Ok(EXIT_OK)
        }
        CaseAction::Export { session, out } => {
            let journal = CaseJournal::open(&session)?;
            let header = load_header(&session)?;
            let mut output = relift_core::safety::create_auxiliary_file(&header.source, &out)?;
            serde_json::to_writer_pretty(&mut output.file, &journal)?;
            output.file.write_all(b"\n")?;
            output.file.sync_all()?;
            if json_output {
                print_json(&json!({
                    "out": output.path,
                    "event_count": journal.events.len(),
                    "head_hash": journal.head_hash(),
                }))?;
            } else {
                println!("exported: {}", output.path.display());
            }
            Ok(EXIT_OK)
        }
    }
}

fn print_mutation(
    json_output: bool,
    journal: &CaseJournal,
    event_hash: &str,
    message: &str,
) -> anyhow::Result<u8> {
    if json_output {
        print_json(&json!({
            "session_id": journal.session_id,
            "event_count": journal.events.len(),
            "event_hash": event_hash,
            "head_hash": journal.head_hash(),
        }))?;
    } else {
        println!("{message}: {event_hash}");
    }
    Ok(EXIT_OK)
}

fn print_result(
    json_output: bool,
    journal: &CaseJournal,
    limit: usize,
    heading: &str,
) -> anyhow::Result<u8> {
    let start = journal.events.len().saturating_sub(limit);
    let events: Vec<&relift_core::case::CaseEvent> = journal.events.iter().skip(start).collect();
    if json_output {
        print_json(&json!({
            "schema": journal.schema,
            "session_id": journal.session_id,
            "event_count": journal.events.len(),
            "events_shown": events.len(),
            "head_hash": journal.head_hash(),
            "tags": journal.tags(),
            "notes": journal.notes().len(),
            "decisions": journal.decisions().into_values().collect::<Vec<_>>(),
            "events": events,
            "integrity": "verified",
        }))?;
    } else {
        println!("{heading}: {}", journal.session_id);
        println!("events:  {}", journal.events.len());
        println!("head:    {}", journal.head_hash());
        println!(
            "tags:    {}",
            journal.tags().into_iter().collect::<Vec<_>>().join(", ")
        );
        for event in events {
            println!(
                "  #{:<5} {} {:<16} {}",
                event.sequence,
                event.kind.as_str(),
                event.actor,
                event.summary
            );
        }
    }
    Ok(EXIT_OK)
}
