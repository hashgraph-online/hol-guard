//! Settings that choose where a toolchain finds its modules or its own
//! install (`PYTHONPATH=src pytest`, `JAVA_HOME=/opt/jdk ./gradlew build`).
//! They load code, so they never pass as inert. In front of a program that
//! already runs the workspace's code with that same toolchain, a literal path
//! only picks which of that code runs, so a human can review the command. In
//! front of any other program (`PYTHONPATH=. aws s3 ls`) it would hand an
//! unrelated tool foreign modules, and the command keeps failing closed.
//! Loader, shell and wrapper hooks (`LD_PRELOAD`, `NODE_OPTIONS`, `BASH_ENV`,
//! `RUSTC_WRAPPER`) have no reviewable form here.

/// Each setting and the programs it may prefix.
const SEARCH_PATH_SETTINGS: [(&str, &[&str]); 3] = [
    (
        "JAVA_HOME",
        &["gradle", "gradlew", "java", "javac", "mvn", "mvnw", "sbt"],
    ),
    ("NODE_PATH", &["bun", "node", "npm", "npx", "pnpm", "yarn"]),
    ("PYTHONPATH", &["py.test", "pytest", "python", "python3"]),
];

const MAX_VALUE_CHARS: usize = 512;

/// The programs `name` may prefix when `value` is a plain path list, or
/// `None` when the setting has no reviewable form.
pub(super) fn programs(name: &str, value: &str) -> Option<&'static [&'static str]> {
    let (_, programs) = SEARCH_PATH_SETTINGS
        .iter()
        .find(|(known, _)| *known == name)?;
    (value.len() <= MAX_VALUE_CHARS
        && value.split(':').all(|entry| {
            inherited_entry(name, entry)
                || (!entry.is_empty() && !entry.starts_with('-') && known_path_entry(entry))
        }))
    .then_some(*programs)
}

/// Whether [`programs`] accepts `value` and every entry is `$PWD`, a folder
/// below it or the setting's own inherited value. A relative entry such as
/// `src` names another folder after a later `cd`, and any other full path can
/// hold modules from outside the project.
pub(super) fn below_this_folder(name: &str, value: &str) -> bool {
    programs(name, value).is_some()
        && value.split(':').all(|entry| {
            inherited_entry(name, entry)
                || ["$PWD", "${PWD}"].iter().any(|folder| {
                    entry.strip_prefix(folder).is_some_and(|rest| {
                        (rest.is_empty() || rest.starts_with('/'))
                            && !rest.contains('$')
                            && !rest.split('/').any(|part| part == "..")
                    })
                })
        })
}

/// Whether `entry` is the setting's own inherited value (`$PYTHONPATH` in
/// `PYTHONPATH=src:$PYTHONPATH`). The program would run with that value if
/// the setting were left out, so it adds nothing the command without the
/// setting lacked.
fn inherited_entry(name: &str, entry: &str) -> bool {
    entry
        .strip_prefix('$')
        .map(|rest| {
            rest.strip_prefix('{')
                .and_then(|braced| braced.strip_suffix('}'))
                .unwrap_or(rest)
        })
        .is_some_and(|variable| variable == name)
}

fn known_path_entry(entry: &str) -> bool {
    let mut index = 0;
    let mut saw_variable = false;
    let chars: Vec<char> = entry.chars().collect();
    while index < chars.len() {
        if chars[index] != '$' {
            if !chars[index].is_ascii_alphanumeric() && !"/._-+@".contains(chars[index]) {
                return false;
            }
            index += 1;
            continue;
        }
        let rest: String = chars[index..].iter().collect();
        let consumed = if rest.starts_with("$HOME")
            && chars
                .get(index + 5)
                .is_none_or(|character| *character != '_' && !character.is_ascii_alphanumeric())
        {
            5
        } else if rest.starts_with("$PWD")
            && chars
                .get(index + 4)
                .is_none_or(|character| *character != '_' && !character.is_ascii_alphanumeric())
        {
            4
        } else if rest.starts_with("${HOME}") {
            7
        } else if rest.starts_with("${PWD}") {
            6
        } else {
            return false;
        };
        saw_variable = true;
        index += consumed;
    }
    saw_variable || !entry.is_empty()
}

/// Whether `executable` is in every list of `required`.
pub(super) fn admits(required: &[&'static [&'static str]], executable: &str) -> bool {
    let name = executable.rsplit(['/', '\\']).next().unwrap_or(executable);
    let name = match name.strip_prefix("python3.") {
        Some(minor) if !minor.is_empty() && minor.bytes().all(|byte| byte.is_ascii_digit()) => {
            "python3"
        }
        _ => name,
    };
    required.iter().all(|programs| programs.contains(&name))
}

/// Record a setting that is not inert for the reviewed projection; `None`
/// when no program may run with it unreviewed by the extension controls.
pub(super) fn review(
    setting: Option<&mut super::reviewed::Reviewed>,
    required: &mut Vec<&'static [&'static str]>,
    name: &str,
    value: &str,
    context: super::PathContext<'_>,
) -> Option<()> {
    let reviewed = setting?;
    let search_path = !super::settings::reviewable_assignment(name, value, context);
    if search_path {
        required.push(programs(name, value)?);
    }
    super::reviewed::record(reviewed, name, value, search_path);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::programs;

    #[test]
    fn accepts_known_home_and_pwd_expansions() {
        for value in [
            "$HOME/x/target",
            "${HOME}/x/target",
            "$PWD/src",
            "src:$HOME/lib",
            "src:$PYTHONPATH",
            "$PWD:${PYTHONPATH}",
        ] {
            assert!(programs("PYTHONPATH", value).is_some(), "{value}");
        }
    }

    #[test]
    fn rejects_executable_substitutions_and_unknown_variables() {
        for value in ["$(id)", "$OTHER/src", "$HOME/$(id)", "$HOME;touch /tmp/x"] {
            assert!(programs("PYTHONPATH", value).is_none(), "{value}");
        }
        // Only a setting's own value is inherited, and only as a whole entry.
        for (name, value) in [
            ("PYTHONPATH", "src:$NODE_PATH"),
            ("PYTHONPATH", "src:$PYTHONPATH/x"),
            ("PYTHONPATH", "src:${PYTHONPATH"),
            ("NODE_PATH", "lib:$PYTHONPATH"),
        ] {
            assert!(programs(name, value).is_none(), "{name}={value}");
        }
    }
}
