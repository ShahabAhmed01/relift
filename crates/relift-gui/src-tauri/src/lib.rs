//! Relift GUI - Tauri 2 backend library.
//!
//! This library contains the Tauri command handlers and state management
//! for the Relift GUI application.

pub mod case_commands;
pub mod commands;
pub mod state;

use tracing::info;

// ===== Re-export command types =====

pub use commands::{
    CandidateDto, DeviceInfoDto, FilesystemSummaryDto, ImageOptionsDto, ImageResultDto,
    RecoverOptionsDto, RecoveryProgressDto, RecoverySummaryDto, RescueDomainInfoDto,
    RescueMapRangeDto, RescueMapSummaryDto, RescueOptionsDto, RescuePhaseDto, RescueProgressDto,
    RescueResultDto, ScanOptionsDto, ScanProgressDto, SessionSummaryDto,
};
pub use state::AppState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(state::AppState::default())
        .invoke_handler(tauri::generate_handler![
            commands::list_devices_cmd,
            commands::scan_cmd,
            commands::cancel_scan_cmd,
            commands::list_candidates_page_cmd,
            commands::candidate_selection_summary_cmd,
            commands::candidate_count_cmd,
            commands::candidate_preview_cmd,
            commands::recover_cmd,
            commands::cancel_recover_cmd,
            commands::create_image_cmd,
            commands::cancel_image_cmd,
            commands::inspect_rescue_domain_cmd,
            commands::rescue_domain_cmd,
            commands::cancel_rescue_cmd,
            commands::doctor_cmd,
            commands::export_report_cmd,
            commands::export_selection_cmd,
            commands::import_selection_cmd,
            commands::fs_check_cmd,
            commands::select_directory,
            commands::get_sessions_dir,
            case_commands::case_status_cmd,
            case_commands::case_init_cmd,
            case_commands::case_note_cmd,
            case_commands::case_tag_add_cmd,
            case_commands::case_tag_remove_cmd,
            case_commands::case_review_cmd,
            case_commands::case_verify_cmd,
            case_commands::case_export_cmd,
        ])
        .setup(|_app| {
            info!("Relift GUI started");
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
