use clap::ValueEnum;
use handrel_core::{Choice, Difference, Job};
use std::collections::BTreeMap;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum Basis {
    Source,
    Target,
    Skip,
}

pub(super) fn check_basis(basis: Option<Basis>, json: bool) -> io::Result<()> {
    if basis.is_none() && (json || !io::stdin().is_terminal()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "noninteractive sync --all requires --basis source, --basis target or --basis skip",
        ));
    }
    Ok(())
}

pub(super) fn choose(
    differences: &BTreeMap<PathBuf, Difference>,
    basis: Option<Basis>,
    job: &Job,
) -> io::Result<Choice> {
    if !show_differences(differences, &mut io::stderr())? {
        return Ok(Choice::Skip);
    }
    if let Some(basis) = basis {
        return Ok(match basis {
            Basis::Source => Choice::Source,
            Basis::Target => Choice::Target,
            Basis::Skip => Choice::Skip,
        });
    }

    // A blocking terminal read is not portably interrupted by Ctrl+C. Keep the
    // sync thread free to unwind the watchers and release the journal lock.
    let (send, recv) = mpsc::sync_channel(1);
    std::thread::Builder::new().spawn(move || {
        let _ = send.send(select(&mut io::stdin().lock(), &mut io::stderr()));
    })?;
    loop {
        match recv.recv_timeout(Duration::from_millis(100)) {
            Ok(choice) => return choice,
            Err(RecvTimeoutError::Timeout) if job.is_cancelled() => return Ok(Choice::Skip),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("initial sync selection stopped"));
            }
        }
    }
}

fn show_differences(
    differences: &BTreeMap<PathBuf, Difference>,
    output: &mut impl Write,
) -> io::Result<bool> {
    if differences.is_empty() {
        writeln!(output, "No differences in the watched scope.")?;
        return Ok(false);
    }
    let mut actionable = true;
    for (path, difference) in differences {
        let label = match difference {
            Difference::Contents => "contents differ",
            Difference::SourceOnly => "source only",
            Difference::TargetOnly => "target only",
            Difference::TypeConflict => {
                actionable = false;
                "file/directory conflict"
            }
        };
        writeln!(output, "  {label}: {}", path.display())?;
    }
    Ok(actionable)
}

fn select(input: &mut impl BufRead, output: &mut impl Write) -> io::Result<Choice> {
    let mut line = String::new();
    loop {
        write!(
            output,
            "Initial sync basis: 1 source [Enter], 2 target, 3 skip: "
        )?;
        output.flush()?;
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "initial sync selection requires explicit input",
            ));
        }
        match line.trim() {
            "" if line.ends_with('\n') => return Ok(Choice::Source),
            "1" => return Ok(Choice::Source),
            "" => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "press Enter to select the source basis",
                ));
            }
            "2" => return Ok(Choice::Target),
            "3" => return Ok(Choice::Skip),
            _ => writeln!(output, "Choose 1, 2, or 3.")?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_conflicting_comparisons_are_displayed_without_prompting() {
        let mut output = Vec::new();
        assert!(!show_differences(&BTreeMap::new(), &mut output).unwrap());
        assert!(String::from_utf8(output).unwrap().contains("No differences"));

        let mut output = Vec::new();
        let differences = BTreeMap::from([
            (PathBuf::from("conflict"), Difference::TypeConflict),
            (PathBuf::from("other"), Difference::SourceOnly),
        ]);
        assert!(!show_differences(&differences, &mut output).unwrap());
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("file/directory conflict: conflict"));
        assert!(output.contains("source only: other"));
    }

    #[test]
    fn selection_requires_input_and_repeats_invalid_choices() {
        let mut output = Vec::new();
        for input in ["", " ", "invalid\n"] {
            assert_eq!(
                select(&mut input.as_bytes(), &mut output)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        for (input, expected) in [
            ("\n", Choice::Source),
            ("1\n", Choice::Source),
            ("2\n", Choice::Target),
            ("3\n", Choice::Skip),
            ("invalid\n2\n", Choice::Target),
        ] {
            assert_eq!(select(&mut input.as_bytes(), &mut output).unwrap(), expected);
        }
    }
}
