"""A Rust helper that builds a login report with a format string.

The report masks the token, and the source writes it as a short prefix
followed by a format placeholder, as in ``Token: gho_{}``. The post-tool
output scan used to read the prefix and the placeholder's opening brace as
a credential value, so an agent could not read the helper's source. The file
is synthetic and holds no credential.
"""

from __future__ import annotations

REPORT_PATH = "portal/native/src/login_report.rs"

REPORT_SOURCE = """\
/// The status lines a login check prints, with the token masked.
pub fn login_report(account: &str, mask: &str) -> String {
    format!(
        "Logged in as {account}\\n  - Token: gho_{}\\n  - Scopes: repo, read:org\\n",
        mask
    )
}
"""

SOURCES = {REPORT_PATH: REPORT_SOURCE}
