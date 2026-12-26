//! Which page each tab shows, as far as Guard knows.

use std::collections::HashMap;

const MAX_TABS: usize = 32;

/// The last page of each tab. The empty name stands for the tab used last.
#[derive(Debug, Clone, Default)]
pub struct Pages(HashMap<String, String>);

impl Pages {
    /// The page of `tab`. A tab that is named and not known is no other tab.
    pub fn get(&self, tab: &str) -> Option<&str> {
        self.0.get(tab).map(String::as_str)
    }

    /// `tab` shows `page` now. A call that names no tab moved one of them, and Guard cannot tell
    /// which. So a named tab last seen elsewhere is not known until the browser names it again.
    pub fn set(&mut self, tab: &str, page: &str) {
        if tab.is_empty() {
            self.0.retain(|_, known| known == page);
        }
        if self.0.len() >= MAX_TABS && !self.0.contains_key(tab) {
            self.0.clear();
        }
        self.0.insert(tab.to_owned(), page.to_owned());
        self.0.insert(String::new(), page.to_owned());
    }
}
