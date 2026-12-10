// Hide the console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--vault-service") {
        let state = args.get(2).map(std::path::PathBuf::from).unwrap_or_else(hexseal_lib::vault_state_path);
        hexseal_lib::run_vault_service(&state);
    }
    hexseal_lib::run()
}
