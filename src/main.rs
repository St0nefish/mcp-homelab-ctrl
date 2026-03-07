use homelab_deployer::cli;
use homelab_deployer::output;

fn main() {
    if let Err(e) = cli::run() {
        output::log_error(&e.to_string());
        std::process::exit(1);
    }
}
