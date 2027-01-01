//! How a boxed list ended, for the process that runs it.

use super::refusal::{record, unavailable, Refusal, REFUSED, UNAVAILABLE};
use super::{output, request, run};

/// The exit status of a boxed list, and whether any of it started.
pub(crate) struct Ended {
    pub(crate) status: i32,
    pub(crate) started: bool,
}

/// Run the list `arguments` name, telling the agent and Guard of a refusal.
pub(crate) fn run_here(arguments: &[String]) -> Ended {
    let (mut stdout, mut stderr) = (std::io::stdout(), std::io::stderr());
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
