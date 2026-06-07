use clap::CommandFactory;
use clap_complete::generate;
use std::io;

pub fn generate_completions(shell: clap_complete::Shell) {
    let mut cmd = crate::cli::Cli::command();
    generate(shell, &mut cmd, "dcc", &mut io::stdout());
}
