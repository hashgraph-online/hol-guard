//! How a boxed list ended, for the process that runs it.

use super::refusal::{record, unavailable, Refusal, REFUSED, UNAVAILABLE};
use super::{output, request, run};
use crate::restricted_backend::{display_text, OUTPUT_LIMIT, TRUNCATED};
use std::io::{Result, Write};

/// One stream of a whole run, kept to the size and the characters Guard's
/// other launcher passes on: a program must not drive the harness's terminal
/// or fill its context. Line ends stay as the program wrote them, as they do
/// without the sandbox.
pub(crate) struct Shown<W> {
    to: W,
    left: usize,
    cut: bool,
}

impl<W: Write> Shown<W> {
    pub(crate) fn new(to: W) -> Self {
        Self {
            to,
            left: OUTPUT_LIMIT,
            cut: false,
        }
    }
}

impl<W: Write> Write for Shown<W> {
    fn write(&mut self, bytes: &[u8]) -> Result<usize> {
        if self.cut {
            return Ok(bytes.len());
        }
        let kept = bytes.len().min(self.left);
        self.left -= kept;
        self.cut = kept < bytes.len();
        self.to.write_all(printable(&bytes[..kept]).as_bytes())?;
        if self.cut {
            self.to.write_all(TRUNCATED.as_bytes())?;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> Result<()> {
        self.to.flush()
    }
}

/// `raw` with its control characters replaced, except in its line ends.
fn printable(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let lines: Vec<String> = text
        .split("\r\n")
        .map(|line| display_text(line.as_bytes()))
        .collect();
    lines.join("\r\n")
}

/// The exit status of a boxed list, and whether any of it started.
pub(crate) struct Ended {
    pub(crate) status: i32,
    pub(crate) started: bool,
}

/// Run the list `arguments` name, telling the agent and Guard of a refusal.
pub(crate) fn run_here(arguments: &[String]) -> Ended {
    let mut stdout = Shown::new(std::io::stdout());
    let mut stderr = Shown::new(std::io::stderr());
    let mut sinks = output::Sinks {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let Some(request) = request(&arguments[1..]) else {
        let refusal = unavailable("The sandbox request could not be read.");
        sinks.err(format!("{}: {}\n", refusal.reason, refusal.message).as_bytes());
        return refused(&refusal);
    };
    match run(&request, &mut sinks) {
        Ok(status) => Ended {
            status,
            started: true,
        },
        Err(refusal) => {
            sinks.err(format!("{}: {}\n", refusal.reason, refusal.message).as_bytes());
            sinks.err(format!("{}\n", record(&request.input, &refusal)).as_bytes());
            refused(&refusal)
        }
    }
}

fn refused(refusal: &Refusal) -> Ended {
    Ended {
        status: REFUSED,
        started: refusal.reason != UNAVAILABLE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_boxed_list_shows_a_bounded_printable_stream() {
        let mut seen = Vec::new();
        let mut shown = Shown::new(&mut seen);
        shown.write_all(b"one\r\n\x1b[2J\ttwo\n").unwrap();
        assert_eq!(seen, "one\r\n\u{fffd}[2J\ttwo\n".as_bytes());

        // Only a whole Windows line end is one: a lone return rewrites a line.
        let mut seen = Vec::new();
        Shown::new(&mut seen)
            .write_all(b"kept\rgone\r\r\nend\r")
            .unwrap();
        assert_eq!(seen, "kept\u{fffd}gone\u{fffd}\r\nend\u{fffd}".as_bytes());

        // The limit covers every step of the list together.
        let mut seen = Vec::new();
        let mut shown = Shown::new(&mut seen);
        shown.write_all(&vec![b'a'; OUTPUT_LIMIT]).unwrap();
        shown.write_all(b"b").unwrap();
        shown.write_all(b"c").unwrap();
        assert_eq!(seen.len(), OUTPUT_LIMIT + TRUNCATED.len());
        assert!(seen.ends_with(TRUNCATED.as_bytes()));
    }
}
