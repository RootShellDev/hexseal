mod commands;
mod keystore;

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
        ])
        .run(tauri::generate_context!())
        .expect("error while running HexSeal");
}
