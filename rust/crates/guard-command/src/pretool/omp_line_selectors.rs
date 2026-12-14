//! OMP's line-window selectors, such as `notes.md:10-20`.

/// OMP's line windows: `N`, `N-`, `N-M`, `N+K` and `-N`, alone or joined by
/// commas. Each picks lines of the same file or entries of the same directory,
/// so it reads no more than the bare path would.
pub(in crate::pretool) fn line_selector(selector: &str) -> bool {
    selector.len() <= 256
        && selector.split(',').count() <= 32
        && selector.split(',').all(line_window)
}

fn line_window(window: &str) -> bool {
    if let Some(count) = window.strip_prefix('-') {
        return line_number(count).is_some();
    }
    if let Some((start, count)) = window.split_once('+') {
        return line_number(start).is_some() && line_number(count).is_some();
    }
    match window.split_once('-') {
        Some((start, "")) => line_number(start).is_some(),
        Some((start, end)) => line_number(start)
            .zip(line_number(end))
            .is_some_and(|(start, end)| start <= end),
        None => line_number(window).is_some(),
    }
}

/// A positive decimal line number, digits only.
fn line_number(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>().ok().filter(|number| *number > 0)
}
