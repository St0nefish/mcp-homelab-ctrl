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
