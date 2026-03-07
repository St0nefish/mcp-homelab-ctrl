use colored::Colorize;
use std::io::{self, Write};

pub fn log_info(message: &str) {
    println!("{}", format!("ℹ {message}").blue());
}

pub fn log_step(message: &str) {
    println!("{}", format!("▶ {message}").blue());
}

pub fn log_success(message: &str) {
    println!("{}", format!("✓ {message}").green());
}

pub fn log_warn(message: &str) {
    println!("{}", format!("⚠ {message}").yellow());
}

pub fn log_error(message: &str) {
    let _ = writeln!(io::stderr(), "{}", format!("✗ {message}").red().bold());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_log_info_does_not_panic() {
        log_info("test");
    }

    #[test]
    fn test_log_step_does_not_panic() {
        log_step("test");
    }

    #[test]
    fn test_log_success_does_not_panic() {
        log_success("test");
    }

    #[test]
    fn test_log_warn_does_not_panic() {
        log_warn("test");
    }
}
