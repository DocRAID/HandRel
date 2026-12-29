use handrel_core::{Choice, Difference};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

pub fn choose(differences: &BTreeMap<PathBuf, Difference>) -> io::Result<Choice> {
    let mut output = io::stdout().lock();
    if !show_differences(differences, &mut output)? {
        return Ok(Choice::Skip);
    }
    select(&mut io::stdin().lock(), &mut output)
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
