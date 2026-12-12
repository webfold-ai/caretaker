// SPDX-License-Identifier: MIT
// Copyright (c) 2018 Sebastian Geisler (upstream cargo-remote); rewritten for roadrunner, see UPSTREAM.md.

//! `cargo-remote` binary; `cargo remote ...` finds it on `PATH`. See the library crate doc.

use cargo_remote::cli::{self, CliError};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match cli::parse(&args) {
        Err(CliError::Usage(m)) if m == "help" => {
            println!("{}", cli::USAGE);
            0
        }
        Err(e) => {
            eprintln!("cargo-remote: {e}\n\n{}", cli::USAGE);
            2
        }
        Ok(opts) => match cli::run(opts).await {
            Ok(code) => code,
            Err(e) => {
                eprintln!("cargo-remote: {e}");
                2
            }
        },
    };
    std::process::exit(i32::from(code));
}
