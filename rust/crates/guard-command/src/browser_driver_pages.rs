//! The pages the agent itself opened in the browser of the public Playwright driver (Silent
//! Browser Protection, C1): the state `product-opened-site`.
//!
//! A page is known once two things agree: the address of an open that ran, and the page the driver
//! says it ended on. A page's text, a tool's description and the agent's own words change nothing
//! here. After a step that can move the page it is in doubt until the driver names it again. In
//! doubt means ask.
//!
//! Only looking gets quieter. A click, typing, a key and a script that does more than read keep the
//! answer they have today, on a local page too: the driver's browser can hold the sign-ins of
//! earlier sessions.

use crate::browser_driver_step::{DriverCall, DriverStep};
use crate::browser_opened_tabs::Site;

const MAX_PAGES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Page {
    /// An empty tab the agent asked for.
    Blank,
    /// The agent opened this address, and the driver confirmed it.
    Opened {
        site: Site,
        address: String,
        /// No step that could move the page ran since the driver last named it.
        sure: bool,
    },
    Unknown,
}

/// The pages of one session's driver, in the order of its tabs.
#[derive(Debug, Clone, Default)]
pub struct DriverPages {
    pages: Vec<Page>,
    /// The tab in front, while Guard knows which one it is.
    front: Option<usize>,
}

impl DriverPages {
    /// Whether `call` is quiet on the pages Guard knows.
    pub fn covers(&self, call: &DriverCall) -> bool {
        match call.step {
            DriverStep::Look => {
                matches!(self.at(self.front), Some(Page::Opened { sure: true, .. }))
            }
            // The answer shows the title and the address of every tab.
            DriverStep::List | DriverStep::New => !call.shared_server && self.only_the_agents(),
            DriverStep::Select(tab) => {
                !call.shared_server
                    && self.only_the_agents()
                    && matches!(self.at(Some(tab)), Some(Page::Opened { .. }))
            }
            _ => false,
        }
    }

    /// The addresses of the known pages `call` shows, for the saved blocks.
    pub fn addresses(&self, call: &DriverCall) -> Vec<String> {
        let shown = match call.step {
            DriverStep::List | DriverStep::New | DriverStep::Select(_) => self.pages.as_slice(),
            _ => self.at(self.front).map_or(&[][..], std::slice::from_ref),
        };
        let address = |page: &Page| match page {
            Page::Opened { address, .. } => Some(address.clone()),
            _ => None,
        };
        shown.iter().filter_map(address).collect()
    }

    /// `call` is about to run.
    pub fn starts(&mut self, call: &DriverCall) {
        match call.step {
            DriverStep::Open(_) => self.put(Page::Unknown),
            DriverStep::New => self.push(Page::Blank),
            DriverStep::Select(tab) if self.front != Some(tab) => {
                self.front = (tab < self.pages.len()).then_some(tab);
                self.doubt();
            }
            DriverStep::Close => {
                // The tabs that are left have moved up, and nobody says which is in front.
                self.pages = vec![Page::Unknown];
                self.front = None;
            }
            DriverStep::Other => self.doubt(),
            DriverStep::Look | DriverStep::Still | DriverStep::List | DriverStep::Select(_) => {}
        }
    }

    /// A person is asked about `call`. They may let it run, and its answer may never reach Guard.
    pub fn asked(&mut self, call: &DriverCall) {
        match call.step {
            DriverStep::Open(_) | DriverStep::Other => self.doubt(),
            // The tabs may have changed, and nobody says which one is in front.
            DriverStep::New | DriverStep::Select(_) | DriverStep::Close => {
                self.pages = vec![Page::Unknown];
                self.front = None;
            }
            DriverStep::Look | DriverStep::Still | DriverStep::List => {}
        }
    }

    /// `call` ran, and the driver says it ended on `page`.
    pub fn answered(&mut self, call: &DriverCall, page: Option<&str>) {
        let page = page.filter(|_| call.reports);
        let reported = page.and_then(Site::of);
        if let DriverStep::Open(address) = &call.step {
            let site = Site::of(address).filter(|site| reported.as_ref() == Some(site));
            self.put(site.map_or(Page::Unknown, |site| Page::Opened {
                site,
                address: page.unwrap_or(address).to_owned(),
                sure: true,
            }));
            return;
        }
        let (Some(shown), Some(front)) = (page, self.front) else {
            return;
        };
        match self.pages.get_mut(front) {
            Some(Page::Opened {
                site,
                address,
                sure,
            }) if reported.as_ref() == Some(site) => {
                shown.clone_into(address);
                *sure = true;
            }
            // The page went to a site the agent did not open.
            Some(other) if *other != Page::Blank || shown != "about:blank" => {
                *other = Page::Unknown;
            }
            _ => {}
        }
    }

    fn at(&self, tab: Option<usize>) -> Option<&Page> {
        self.pages.get(tab?)
    }

    /// The agent opened a page, and every tab is its own.
    fn only_the_agents(&self) -> bool {
        self.pages
            .iter()
            .any(|page| matches!(page, Page::Opened { .. }))
            && !self.pages.contains(&Page::Unknown)
    }

    fn doubt(&mut self) {
        let front = self.front.and_then(|tab| self.pages.get_mut(tab));
        if let Some(Page::Opened { sure, .. }) = front {
            *sure = false;
        }
    }

    /// Puts `page` in the tab in front.
    fn put(&mut self, page: Page) {
        match self.front.and_then(|tab| self.pages.get_mut(tab)) {
            Some(front) => *front = page,
            None => self.push(page),
        }
    }

    fn push(&mut self, page: Page) {
        if self.pages.len() >= MAX_PAGES {
            self.pages = vec![Page::Unknown];
        }
        self.pages.push(page);
        self.front = Some(self.pages.len() - 1);
    }
}

#[cfg(test)]
#[path = "browser_driver_pages_tests.rs"]
mod tests;
