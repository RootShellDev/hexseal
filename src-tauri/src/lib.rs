mod commands;
mod keystore;
mod vault;
mod vault_cmds;

pub use vault::state_path as vault_state_path;

pub fn run_vault_service(state: &std::path::Path) -> ! {
    vault::run_service(state)
}

use std::sync::Mutex;

use tauri::{Emitter, Manager};

use commands::{Jobs, Launch, parse_args};
use keystore::KeyStore;

pub fn run() {
    tauri::Builder::default()
        // Must be registered first: forwards Explorer "Encrypt with HexSeal"
        // calls and double-clicked .hxs files to the running window.
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            if let Some(req) = parse_args(argv) {
                let _ = app.emit("hexseal://open", req);
            }
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.show();
                let _ = w.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .manage(Jobs::default())
        .manage(Launch(Mutex::new(parse_args(std::env::args()))))
        .setup(|app| {
            let dir = app.path().app_data_dir()?.join("keys");
            std::fs::create_dir_all(&dir)?;
            app.manage(KeyStore::new(dir));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::launch_request,
            commands::inspect_paths,
            commands::encrypt,
            commands::decrypt,
            commands::change_protection,
            commands::shred,
            commands::cancel_job,
            commands::password_strength,
            commands::generate_password,
            commands::keys_list,
            commands::key_create,
            commands::key_import_identity,
            commands::key_public_armored,
            commands::key_save_public,
            commands::key_backup_identity,
            commands::contact_import_text,
            commands::contact_import_file,
            commands::key_delete,
            vault_cmds::vault_service_status,
            vault_cmds::vault_service_start,
            vault_cmds::vault_list,
            vault_cmds::vault_mount,
            vault_cmds::vault_unmount,
            vault_cmds::vault_unmount_all,
            vault_cmds::vault_create,
            vault_cmds::vault_change_password,
            vault_cmds::vault_restore_headers,
            vault_cmds::vault_capacity,
            vault_cmds::bitlocker_status,
            vault_cmds::bitlocker_open_settings,
            vault_cmds::vault_prepare_update,
        ])
        .build(tauri::generate_context!())
        .expect("error while building HexSeal")
        .run(|_app, event| {
            if let tauri::RunEvent::Exit = event {
                vault_cmds::shutdown_if_idle();
            }
        });
}
