//! The directories each step of a `&&`, `||` and `;` list can run in.

use super::super::super::entered_directory::enterable_directory;

/// Where the shell can be once the steps so far have run, kept apart for a
/// list whose last step succeeded and one whose last step failed: `&&` goes
/// on from the first, `||` from the second and `;` from both.
pub(super) struct Reach {
    here: Vec<String>,
    succeeded: Vec<String>,
    failed: Vec<String>,
}

impl Reach {
    pub(super) fn from(start: &str) -> Self {
        Self {
            here: vec![start.to_owned()],
            succeeded: Vec::new(),
            failed: Vec::new(),
        }
    }

    /// The directories the step now being read can run in.
    pub(super) fn here(&self) -> &Vec<String> {
        &self.here
    }

    /// The most directories any later step can start in.
    pub(super) fn len(&self) -> usize {
        self.succeeded.len() + self.failed.len()
    }

    /// Moves on to the step after `separator`. Whatever that step leaves
    /// behind is added by [`Self::read`] or [`Self::enter`].
    pub(super) fn join(&mut self, separator: &str) {
        match separator {
            // Each stage runs where the pipeline started.
            "|" => {}
            "&&" => self.here = std::mem::take(&mut self.succeeded),
            "||" => self.here = std::mem::take(&mut self.failed),
            _ => {
                self.here = std::mem::take(&mut self.succeeded);
                add(&mut self.here, std::mem::take(&mut self.failed));
            }
        }
    }

    /// A step that stays where it is may succeed or fail.
    pub(super) fn read(&mut self) {
        add(&mut self.succeeded, self.here.clone());
        add(&mut self.failed, self.here.clone());
    }

    /// A `cd` whose target is `entered` from each directory in turn. It fails
    /// only where the shell may not enter that target, and then stays.
    pub(super) fn enter(&mut self, entered: Vec<String>) {
        let stayed = self
            .here
            .iter()
            .zip(&entered)
            .filter(|(_, target)| !enterable_directory(target))
            .map(|(from, _)| from.clone())
            .collect();
        add(&mut self.failed, stayed);
        add(&mut self.succeeded, entered);
    }
}

pub(super) fn add(directories: &mut Vec<String>, more: Vec<String>) {
    for directory in more {
        if !directories.contains(&directory) {
            directories.push(directory);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::Reach;

    /// `cd /` works from anywhere, and nothing can enter the other name.
    const OPEN: &str = "/";
    const SHUT: &str = "/synthetic-missing-directory";

    fn after(steps: &[(&str, Option<&str>)]) -> Vec<String> {
        let mut reach = Reach::from("/start");
        for (separator, target) in steps {
            if !separator.is_empty() {
                reach.join(separator);
            }
            match target {
                Some(target) => {
                    let entered = vec![(*target).to_owned(); reach.here().len()];
                    reach.enter(entered);
                }
                None => reach.read(),
            }
        }
        reach.join(";");
        reach.here().clone()
    }

    #[test]
    fn a_step_runs_where_the_steps_before_it_leave_the_shell() {
        for (steps, left) in [
            (vec![("", None)], vec!["/start"]),
            (vec![("", Some(OPEN))], vec![OPEN]),
            (vec![("", Some(SHUT))], vec![SHUT, "/start"]),
            // The read may fail, and then the `cd` never runs.
            (vec![("", None), ("&&", Some(OPEN))], vec![OPEN, "/start"]),
            (vec![("", None), (";", Some(OPEN))], vec![OPEN]),
            (
                vec![("", Some(OPEN)), ("&&", None), ("||", None)],
                vec![OPEN],
            ),
            (
                vec![("", None), ("|", None), ("&&", Some(OPEN))],
                vec![OPEN, "/start"],
            ),
        ] {
            assert_eq!(after(&steps), left, "{steps:?}");
        }
    }

    #[test]
    fn a_step_after_and_runs_only_where_the_cd_led() {
        let mut reach = Reach::from("/start");
        reach.enter(vec![SHUT.to_owned()]);
        reach.join("&&");
        assert_eq!(reach.here(), &vec![SHUT.to_owned()]);
        reach.read();
        reach.join("||");
        assert_eq!(reach.here(), &vec!["/start".to_owned(), SHUT.to_owned()]);
    }
}
