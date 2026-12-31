//! The few `.cmd` launcher shapes whose Node script is known from their text.
//!
//! npm, the `cmd-shim` package and corepack write fixed templates that only
//! find `node.exe` and hand every argument to one script. A launcher is read as
//! one of those only when the whole file matches the template, so no other
//! statement can hide in it. Anything else is not recognised.

/// A recognised launcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Launcher {
    /// The script, relative to the launcher's own directory.
    pub(crate) script: String,
    /// npm's own launcher prefers the copy of this script under the global
    /// prefix when one is installed there.
    pub(crate) prefers_global_prefix: bool,
}

const MAX_LAUNCHER_BYTES: usize = 16 * 1024;

const NPM_HEAD: &[&str] = &[
    ":: created by npm, please don't edit manually.",
    "@echo off",
    "setlocal",
    "set \"node_exe=%~dp0\\node.exe\"",
    "if not exist \"%node_exe%\" (",
    "set \"node_exe=node\"",
    ")",
];

const CMD_SHIM_HEAD: &[&str] = &[
    "@echo off",
    "goto start",
    ":find_dp0",
    "set dp0=%~dp0",
    "exit /b",
    ":start",
    "setlocal",
    "call :find_dp0",
    "if exist \"%dp0%\\node.exe\" (",
    "set \"_prog=%dp0%\\node.exe\"",
    ") else (",
    "set \"_prog=node\"",
    "set pathext=%pathext:;.js;=;%",
    ")",
];

const CMD_SHIM_LAST: &str =
    "endlocal & goto #_undefined_# 2>nul || title %comspec% & \"%_prog%\" \"%dp0%";

/// Lines of the file with runs of blanks collapsed and empty lines dropped,
/// each beside its lower-case form. `cmd.exe` reads neither difference.
fn lines(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(|line| {
            line.split([' ', '\t'])
                .filter(|word| !word.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|line| !line.is_empty())
        .map(|line| (line.to_ascii_lowercase(), line))
        .collect()
}

/// `\dir\name.js`, in characters `cmd.exe` gives no meaning to.
fn script_path(text: &str) -> Option<String> {
    let relative = text.strip_prefix('\\')?;
    let plain = relative
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"\\.-_@+".contains(&byte));
    let node_script = [".js", ".cjs", ".mjs"]
        .iter()
        .any(|extension| relative.ends_with(extension));
    (plain && node_script && !relative.starts_with('\\')).then(|| relative.to_owned())
}

fn starts_with_lines(lines: &[(String, String)], expected: &[&str]) -> bool {
    lines.len() >= expected.len()
        && lines
            .iter()
            .zip(expected)
            .all(|((lowered, _), expected)| lowered == expected)
}

/// The script between `before` and the closing `" %*`, in its original case.
fn captured(line: &(String, String), before: &str) -> Option<String> {
    let (lowered, original) = line;
    if !lowered.starts_with(before) {
        return None;
    }
    script_path(original.get(before.len()..)?.strip_suffix("\" %*")?)
}

/// npm's own `npm.cmd` and `npx.cmd`, in the two forms npm has shipped.
fn npm_launcher(lines: &[(String, String)]) -> Option<Launcher> {
    if !starts_with_lines(lines, NPM_HEAD) {
        return None;
    }
    let set = |name: &str, script: &str| {
        format!("set \"{name}=%~dp0\\node_modules\\npm\\bin\\{script}\"")
    };
    let rest: Vec<&str> = lines[NPM_HEAD.len()..]
        .iter()
        .map(|(lowered, _)| lowered.as_str())
        .collect();
    for (cli, variable) in [("npm", "npm_cli_js"), ("npx", "npx_cli_js")] {
        let script = format!("{cli}-cli.js");
        let found = format!("npm_prefix_{variable}");
        let tail = |prefix_command: &str| {
            [
                format!("for /f \"delims=\" %%f in ('call \"%node_exe%\" {prefix_command}') do ("),
                format!("set \"{found}=%%f\\node_modules\\npm\\bin\\{script}\""),
                ")".to_owned(),
                format!("if exist \"%{found}%\" ("),
                format!("set \"{variable}=%{found}%\""),
                ")".to_owned(),
                format!("\"%node_exe%\" \"%{variable}%\" %*"),
            ]
        };
        let mut current = vec![
            set("npm_prefix_js", "npm-prefix.js"),
            set(variable, &script),
        ];
        current.extend(tail("\"%npm_prefix_js%\""));
        let mut older = vec![set("npm_cli_js", "npm-cli.js")];
        if cli == "npx" {
            older.push(set(variable, &script));
        }
        older.extend(tail("\"%npm_cli_js%\" prefix -g"));
        if rest == current || rest == older {
            return Some(Launcher {
                script: format!("node_modules\\npm\\bin\\{script}"),
                prefers_global_prefix: true,
            });
        }
    }
    None
}

/// What `cmd-shim` writes for a package's `bin` script.
fn cmd_shim_launcher(lines: &[(String, String)]) -> Option<Launcher> {
    let (last, head) = lines.split_last()?;
    if head.len() != CMD_SHIM_HEAD.len() || !starts_with_lines(head, CMD_SHIM_HEAD) {
        return None;
    }
    Some(Launcher {
        script: captured(last, CMD_SHIM_LAST)?,
        prefers_global_prefix: false,
    })
}

/// The older `cmd-shim` template, which corepack still ships.
fn two_branch_launcher(lines: &[(String, String)]) -> Option<Launcher> {
    let [setlocal, exists, bundled, otherwise, pathext, searched, end] = lines else {
        return None;
    };
    let fixed = setlocal.0 == "@setlocal"
        && exists.0 == "@if exist \"%~dp0\\node.exe\" ("
        && otherwise.0 == ") else ("
        && pathext.0 == "@set pathext=%pathext:;.js;=;%"
        && end.0 == ")";
    let script = captured(bundled, "\"%~dp0\\node.exe\" \"%~dp0")?;
    let same = captured(searched, "node \"%~dp0")? == script;
    (fixed && same).then_some(Launcher {
        script,
        prefers_global_prefix: false,
    })
}

/// The script a launcher file starts, when its text is a known template.
pub(crate) fn recognised(bytes: &[u8]) -> Option<Launcher> {
    if bytes.len() > MAX_LAUNCHER_BYTES || !bytes.is_ascii() || bytes.contains(&0) {
        return None;
    }
    let lines = lines(std::str::from_utf8(bytes).ok()?);
    npm_launcher(&lines)
        .or_else(|| cmd_shim_launcher(&lines))
        .or_else(|| two_branch_launcher(&lines))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NPX: &str = include_str!("../tests/fixtures/windows_launchers/npx.cmd.txt");
    const SHIM: &str = include_str!("../tests/fixtures/windows_launchers/cmd-shim.cmd.txt");
    const COREPACK: &str = include_str!("../tests/fixtures/windows_launchers/corepack.cmd.txt");

    fn script(text: &str) -> Option<String> {
        recognised(text.as_bytes()).map(|launcher| launcher.script)
    }

    #[test]
    fn known_templates_name_their_script() {
        let npx = recognised(NPX.as_bytes()).expect("npx launcher");
        assert_eq!(npx.script, r"node_modules\npm\bin\npx-cli.js");
        assert!(npx.prefers_global_prefix);
        assert_eq!(script(&NPX.replace('\n', "\r\n")), Some(npx.script));
        let npm = NPX
            .replace("NPX_CLI_JS", "NPM_CLI_JS")
            .replace("npx-cli.js", "npm-cli.js");
        assert_eq!(
            script(&npm).as_deref(),
            Some(r"node_modules\npm\bin\npm-cli.js")
        );
        assert_eq!(
            script(SHIM).as_deref(),
            Some(r"node_modules\pnpm\bin\pnpm.cjs")
        );
        assert_eq!(
            script(COREPACK).as_deref(),
            Some(r"node_modules\corepack\dist\corepack.js")
        );
    }

    #[test]
    fn the_older_npm_templates_are_known_too() {
        let older = NPX
            .replace(
                "SET \"NPM_PREFIX_JS=%~dp0\\node_modules\\npm\\bin\\npm-prefix.js\"",
                "SET \"NPM_CLI_JS=%~dp0\\node_modules\\npm\\bin\\npm-cli.js\"",
            )
            .replace("\"%NPM_PREFIX_JS%\"'", "\"%NPM_CLI_JS%\" prefix -g'");
        assert_ne!(older, NPX);
        assert_eq!(
            script(&older).as_deref(),
            Some(r"node_modules\npm\bin\npx-cli.js")
        );
    }

    #[test]
    fn any_other_statement_or_script_is_not_recognised() {
        for template in [NPX, SHIM, COREPACK] {
            assert_eq!(script(&format!("{template}\r\ncall other.cmd\r\n")), None);
            assert_eq!(script(&format!("call other.cmd\r\n{template}")), None);
            assert_eq!(script(&template.replace("%*", "%* & other")), None);
            assert_eq!(script(&template.replace("node.exe", "other.exe")), None);
        }
        for replaced in [
            r"node_modules\pnpm\bin\pnpm.vbs",
            r"node_modules\%NAME%\pnpm.cjs",
            r"node_modules\a&b\pnpm.cjs",
            r"node_modules\a^b\pnpm.cjs",
            r"\server\share\pnpm.cjs",
            r"C:\pnpm.cjs",
        ] {
            let changed = SHIM.replace(r"node_modules\pnpm\bin\pnpm.cjs", replaced);
            assert_ne!(changed, SHIM);
            assert_eq!(script(&changed), None, "{replaced}");
        }
        assert_eq!(script("@echo off\r\npython \"%~dp0server.py\"\r\n"), None);
        assert_eq!(script(""), None);
        assert_eq!(recognised(&[b'\xff'; 8]), None);
        assert_eq!(recognised(&vec![b' '; MAX_LAUNCHER_BYTES + 1]), None);
    }
}
