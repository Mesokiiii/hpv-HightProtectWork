//! Entry point for `new_hpw` CLI, daemon service, and native Win32 GUI.

fn main() {
    let code = new_hpw::app::cli::commands::run_from_env();
    std::process::exit(code);
}
