mod analyzer;
mod capture_clock;
mod drawer_motion;
mod drawer_presentation;
mod journey;
mod navigation;
mod packet_filter_ui;
mod packet_list;
mod platform;
mod recording_library;
#[cfg(unix)]
mod recording_staging;
#[cfg(target_os = "macos")]
mod recording_storage_preferences;
#[cfg(target_os = "macos")]
mod recording_storage_view;
mod remote;
mod source;
mod theme;

fn main() -> eframe::Result {
    analyzer::run()
}
