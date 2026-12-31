use super::{arguments_pass, AbsentOperands, ReadContext};

/// `grep` over files that exist, none of them missing.
pub(in crate::pretool::search) fn safe_named_files(
    arguments: &[String],
    context: ReadContext<'_>,
) -> bool {
    let absent = AbsentOperands {
        plain: false,
        recursive: false,
    };
    arguments_pass(arguments, context, false, absent, false)
}
