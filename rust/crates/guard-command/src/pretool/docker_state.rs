//! `docker wait <container>…` and a templated `docker volume inspect`.
//!
//! `docker wait` blocks until each named container stops and prints its exit
//! code. It starts, pulls and changes nothing, and it reads no project file, so
//! a script that runs a job container and then waits for it reads the same
//! state `docker ps` already prints. The command has no option of its own
//! beyond `--help`.
//!
//! The wait is unbounded: on a service that never stops it does not return.
//! That is accepted here. Waiting reads nothing and grants nothing, so a long
//! wait costs the session time and not protection, and the harness's own tool
//! timeout ends the call. `docker logs --follow` is a different case: it keeps
//! streaming container output, which the bounded `--tail` reading exists to
//! limit.
//!
//! `docker volume inspect` prints the whole volume record by default, and that
//! record holds the `--opt` values the volume was created with: a CIFS or NFS
//! volume carries its credentials there, which is why `volume ls --format`
//! stays reviewed as well. Only a `--format` template that names the volume's
//! name, driver, mount point, scope or creation time is read here. The labels,
//! options and status fields, a `json .` dump and every named layout keep the
//! review.

/// The fields of a volume record that hold no creation option or label.
const VOLUME_FIELDS: [&str; 5] = ["Name", "Driver", "Mountpoint", "Scope", "CreatedAt"];

/// `docker wait` names one or more containers and nothing else.
pub(super) fn safe_container_wait(words: &[&str]) -> bool {
    !words.is_empty() && words.iter().all(|word| super::logs::target_name(word))
}

/// `docker volume inspect` with a field-limited `--format` template and one or
/// more volume names.
pub(super) fn safe_volume_inspect(words: &[&str]) -> bool {
    let mut volumes = 0usize;
    let mut formatted = false;
    let mut index = 0;
    while index < words.len() {
        let word = words[index];
        index += 1;
        if !word.starts_with('-') {
            if !super::logs::target_name(word) {
                return false;
            }
            volumes += 1;
            continue;
        }
        let value = match word.split_once('=') {
            Some(("--format", value)) => value,
            None if matches!(word, "-f" | "--format") => match words.get(index) {
                Some(value) => {
                    index += 1;
                    *value
                }
                None => return false,
            },
            _ => return false,
        };
        // A second template would replace the first, so only one is read.
        if formatted || value.len() > 512 || !super::template_fields_safe(value, &VOLUME_FIELDS) {
            return false;
        }
        formatted = true;
    }
    formatted && volumes > 0
}

#[cfg(test)]
#[path = "docker_state_tests.rs"]
mod tests;
