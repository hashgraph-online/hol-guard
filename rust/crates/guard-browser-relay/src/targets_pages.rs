//! The open pages of one connection: which there are, which to show, and which changed.

use super::Tracker;

impl Tracker {
    /// The sessions of every page and frame with its own connection; `None` is the socket's own
    /// page.
    pub(crate) fn page_sessions(&self) -> Vec<Option<String>> {
        let own = self.own_target.as_ref().map(|_| None);
        let pageless = |id| self.targets.get(id).is_some_and(|target| target.pageless);
        let shown = self.sessions.iter().filter(|(_, id)| !pageless(*id));
        let mut sessions: Vec<_> = shown.map(|(key, _)| Some(key.clone())).collect();
        sessions.sort();
        own.into_iter().chain(sessions).collect()
    }

    /// The pages to put in front of the person for a step on `site`, an origin or a domain. The only
    /// page there is when none shows that site, and none at all when Guard would have to guess.
    pub(crate) fn pages_to_show(&self, site: Option<&str>) -> Vec<Option<String>> {
        let mut pages = self.page_sessions();
        let shows = |session: &Option<String>| {
            let origin = self
                .target(session.as_deref())
                .and_then(|target| target.origin.as_deref());
            origin.zip(site).is_some_and(|(origin, site)| {
                let host = origin.split_once("://").map_or(origin, |(_, host)| host);
                let name = host.trim_end_matches(|part: char| part.is_ascii_digit());
                let host = name.strip_suffix(':').unwrap_or(host);
                origin == site
                    || host
                        .strip_suffix(site)
                        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            })
        };
        if pages.iter().any(shows) {
            pages.retain(shows);
        } else if pages.len() != 1 {
            pages.clear();
        }
        pages
    }

    /// Every open page with a number that changes when the page, or a frame in it, shows another
    /// document. Guard's own empty page is no other document.
    pub(crate) fn page_documents(&self) -> Vec<(Option<String>, u64)> {
        let number = |page: &Option<String>| {
            self.target(page.as_deref())
                .map_or(0, |target| target.documents)
        };
        let pages = self.page_sessions().into_iter();
        pages.map(|page| (page.clone(), number(&page))).collect()
    }
}
