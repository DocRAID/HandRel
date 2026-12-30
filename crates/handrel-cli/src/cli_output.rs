use crate::Cli;
use clap::{error::ErrorKind, CommandFactory, FromArgMatches};
use handrel_core::{diagnostic, error_code, TransferReport, TransferState};
use serde_json::{json, Value};
use std::{env, io, process::ExitCode};

pub(super) struct Output {
    command: Option<String>,
}

impl Output {
    pub(super) fn parse() -> Result<(Cli, Self), ExitCode> {
        let mut app = Cli::command();
        let parsed = app.try_get_matches_from_mut(env::args_os()).and_then(|mut args| {
            let command = args.get_flag("json").then(|| {
                let mut path = String::new();
                let mut next = &args;
                while let Some((name, child)) = next.subcommand() {
                    if !path.is_empty() { path.push(' '); }
                    path.push_str(name);
                    next = child;
                }
                path
            });
            Ok((Cli::from_arg_matches_mut(&mut args)?, Self { command }))
        });
        parsed.map_err(|error| {
            // Clap can stop before it sees a global option (even for --help).
            // Recover only known command names, never arbitrary argument values.
            if !env::args_os().skip(1).take_while(|arg| arg != "--").any(|arg| arg == "--json") {
                error.exit();
            }
            let mut current = &app;
            let mut path = String::new();
            let mut args = env::args_os().skip(1);
            while let Some(arg) = args.next() {
                if arg == "--" { break; }
                if arg == "--config" || arg == "--profile" {
                    args.next();
                    continue;
                }
                let Some(name) = arg.to_str() else { continue };
                if name.starts_with('-') { continue; }
                let Some(child) = current.find_subcommand(name) else { break };
                if !path.is_empty() { path.push(' '); }
                path.push_str(child.get_name());
                current = child;
            }
            if path.is_empty() { path.push_str("handrel"); }
            let output = Self { command: Some(path) };
            let code = error.exit_code() as u8;
            match error.kind() {
                ErrorKind::DisplayVersion => output.emit(0, None, json!({"version": env!("CARGO_PKG_VERSION")})),
                ErrorKind::DisplayHelp => output.emit(0, None, json!({"help": error.to_string()})),
                _ => {
                    eprint!("{error}");
                    output.emit(code, Some(error.to_string().trim_end()), Value::Null);
                }
            }
            ExitCode::from(code)
        })
    }

    fn emit(&self, code: u8, error: Option<&str>, data: Value) {
        let Some(command) = self.command.as_deref() else { return };
        let mut result = json!({
            "success": code == 0,
            "command": command,
            "code": code,
            "error": error,
        });
        if code != 0 {
            result["state"] = match code {
                5 | 130 => "CANCELLED",
                3 => "CONFLICT",
                _ => "FAILED",
            }.into();
        }
        if matches!(command, "handoff" | "pull") {
            // Older consumers read transfer fields directly from the root.
            if let Some(report) = data.as_object().filter(|report| report.contains_key("direction")) {
                result.as_object_mut().unwrap().extend(report.clone());
            } else if code != 0 {
                result["direction"] = command.into();
            }
        }
        result["data"] = data;
        println!("{result}");
    }

    pub(super) fn failure(&self, error: &io::Error) -> u8 {
        let message = diagnostic(error);
        eprintln!("Error: {message}");
        let code = error_code(error);
        self.emit(code, Some(&message), Value::Null);
        code
    }

    pub(super) fn success(&self, data: Value) -> u8 {
        self.emit(0, None, data);
        0
    }

    pub(super) fn cancelled(&self) -> u8 {
        let message = "Operation cancelled by Ctrl+C";
        eprintln!("{message}");
        self.emit(130, Some(message), Value::Null);
        130
    }

    pub(super) fn transfer(&self, report: TransferReport) -> io::Result<u8> {
        if let Some(error) = &report.error { eprintln!("{error}"); }
        if self.command.is_some() {
            let data = serde_json::to_value(&report).map_err(io::Error::other)?;
            self.emit(report.code, report.error.as_deref(), data);
        } else {
            let direction = report.direction.as_str();
            let state = match report.state {
                TransferState::Completed => "COMPLETED",
                TransferState::NeedsApproval => "NEEDS_APPROVAL",
                TransferState::Conflict => "CONFLICT",
                TransferState::Failed => "FAILED",
                TransferState::Cancelled => "CANCELLED",
            };
            eprintln!("{direction} {state}: changed={} deleted={} conflicts={}{}", report.changed, report.deleted, report.conflicts,
                report.shutdown.as_ref().map(|outcome| format!(" shutdown={outcome}")).unwrap_or_default());
            if let Some(approval) = &report.approval_digest {
                eprintln!("Review both snapshots, then rerun handrel {direction} --approve-initial {approval}");
            }
        }
        Ok(report.code)
    }
}
