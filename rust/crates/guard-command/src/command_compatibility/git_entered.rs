//! Which directories a Git step's `-C` route is checked from.
//!
//! The shell resolves `cd docs && git -C ../api log` below `docs`, so a
//! relative route is looked up there rather than where the command started.
//! After `cd docs;` the `cd` may have failed and left the step behind, so the
//! route has to hold in both directories. An absolute or `~` route names the
//! same directory from either one, and either one may be what admits it.

use crate::pretool::PathContext;
use crate::CanonicalCommandV1;

/// Where the steps of one command run, as far as its leading `cd` proves.
pub(super) struct Entered {
    /// The `cd` and the directory every later step provably runs in, where
    /// native proofs look those steps up.
    proof: Option<(usize, String)>,
    /// The directory a leading `cd` names when a later step may run either
    /// there or where the command started.
    either: Option<String>,
    /// The directory the reads after a leading `cd` run in, which may climb
    /// out of the working directory.
    read: Option<String>,
}

impl Entered {
    pub(super) fn new(command: &CanonicalCommandV1, context: PathContext<'_>) -> Self {
        let proof = crate::pretool::verified_leading_cd(command, context);
        let read = match &proof {
            Some(_) => None,
            None => crate::pretool::git_read_cwd_compound_context(command, context),
        };
        let either = if proof.is_none() && read.is_none() {
            crate::pretool::verified_leading_cd_target(command, context)
        } else {
            None
        };
        Self {
            proof,
            either,
            read,
        }
    }

    /// The context native proofs ran segment `index` in.
    pub(super) fn proof<'a>(&'a self, index: usize, context: PathContext<'a>) -> PathContext<'a> {
        match &self.proof {
            Some((cd_index, cwd)) if index > *cd_index => PathContext {
                cwd: Some(cwd.as_str()),
                ..context
            },
            _ => context,
        }
    }

    /// Every context segment `index` may resolve a relative route in.
    pub(super) fn routes<'a>(&'a self, index: usize, context: PathContext<'a>) -> Routes<'a> {
        let proof = self.proof(index, context);
        let moved = |cwd: &'a String| PathContext {
            cwd: Some(cwd.as_str()),
            ..context
        };
        let entered = match (&self.read, &self.either) {
            (Some(read), _) if index > 0 => moved(read),
            _ => proof,
        };
        let stayed = match &self.either {
            Some(either) if index > 0 => Some(moved(either)),
            _ => None,
        };
        Routes {
            started: context,
            entered,
            other: stayed,
        }
    }
}

/// The contexts one Git step's routes are read in.
#[derive(Clone, Copy)]
pub(super) struct Routes<'a> {
    started: PathContext<'a>,
    entered: PathContext<'a>,
    other: Option<PathContext<'a>>,
}

impl<'a> Routes<'a> {
    /// A step no `cd` moves.
    #[cfg(test)]
    pub(super) fn unmoved(context: PathContext<'a>) -> Self {
        Self {
            started: context,
            entered: context,
            other: None,
        }
    }

    /// Every directory the step may read in, where its bare operands resolve.
    /// One its route names nothing from is left out: Git stops there.
    pub(super) fn run_in(&self, arguments: &[String]) -> impl Iterator<Item = PathContext<'a>> {
        let stops =
            |at: PathContext<'_>| routes_relative(arguments) && names_nothing(arguments, at);
        match self.other {
            Some(other) if stops(self.entered) => [Some(other), None],
            Some(other) if stops(other) => [Some(self.entered), None],
            other => [Some(self.entered), other],
        }
        .into_iter()
        .flatten()
    }

    /// What `read` makes of `arguments` once their route is admitted from
    /// every directory the step may run in.
    pub(super) fn admitted<'b, T>(
        &self,
        arguments: &'b [String],
        read: impl Fn(&'b [String], PathContext<'_>) -> Option<T>,
    ) -> Option<T> {
        if !routes_relative(arguments) {
            return read(arguments, self.started).or_else(|| read(arguments, self.entered));
        }
        let mut places = self.run_in(arguments);
        let first = read(arguments, places.next()?)?;
        places
            .all(|at| read(arguments, at).is_some())
            .then_some(first)
    }
}

/// Whether Git stops before it reads anything because the first `-C` names no
/// entry below this directory, as `git -C ../api log` does when the `cd docs;`
/// before it failed and nothing called `api` is beside the starting folder.
fn names_nothing(arguments: &[String], context: PathContext<'_>) -> bool {
    let end = super::git::command_index(arguments).unwrap_or(arguments.len());
    let first = arguments[..end].iter().position(|word| word == "-C");
    let Some((cwd, route)) = context
        .cwd
        .zip(first.and_then(|at| arguments[..end].get(at + 1)))
    else {
        return false;
    };
    std::path::Path::new(cwd)
        .join(route)
        .symlink_metadata()
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// Whether a global option before the subcommand names a directory that moves
/// with the working directory.
fn routes_relative(arguments: &[String]) -> bool {
    let end = super::git::command_index(arguments).unwrap_or(arguments.len());
    let relative = |value: &str| {
        !(value.starts_with('~')
            || std::path::Path::new(value).is_absolute()
            || crate::pretool::directory_targets::home_variable::tilde_spelling(value).is_some())
    };
    let mut words = arguments[..end].iter();
    while let Some(word) = words.next() {
        let value = match word.as_str() {
            "-C" | "--git-dir" => words.next().map(String::as_str),
            other => other.strip_prefix("--git-dir="),
        };
        if value.is_some_and(relative) {
            return true;
        }
    }
    false
}
