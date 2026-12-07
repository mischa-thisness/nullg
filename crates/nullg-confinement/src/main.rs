//! `nullg-confinement` CLI entrypoint.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use nullg_confinement::cli::{parse_args, usage_text, CliAction};
use nullg_confinement::prereqs::run_check_prereqs;
use nullg_confinement::runtime::{run_stage1, run_stage2};

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("nullg-confinement: error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let action = parse_args(std::env::args().skip(1)).map_err(|e| e.to_string())?;
    match action {
        CliAction::PrintHelp => {
            print!("{}", usage_text());
            Ok(ExitCode::SUCCESS)
        }
        CliAction::PrintVersion => {
            println!("nullg-confinement {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        CliAction::Stage1(opts) => {
            if opts.check_prereqs {
                return if run_check_prereqs() {
                    Ok(ExitCode::SUCCESS)
                } else {
                    Ok(ExitCode::FAILURE)
                };
            }
            run_stage1(&opts)?;
            Ok(ExitCode::SUCCESS)
        }
        CliAction::Stage2(stage2) => {
            run_stage2(&stage2)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}
