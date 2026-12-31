//! The tabs of a product browser in which the agent itself opened a page (Silent Browser
//! Protection, C1 to C5): the state `product-opened-site`.
//!
//! Guard learns where a tab stands from two things only: the address an allowed open named, and the
//! list of tabs the product adds to its answers ([`crate::browser_tab_report`]). A page's text, a
//! tool's description and the agent's own words change nothing here.
//!
//! A tab is known from the moment the product shows it on the site that was opened, until it shows
//! another site, the list leaves it out, or an answer that should hold the list has none. While a
//! step that can move the page runs, the tab is in doubt. In doubt means ask.

use std::collections::HashMap;

use serde_json::Value;

use crate::browser_leak_address::{is_local, site_of};
use crate::browser_loopback_quiet::loopback_dev_url;
use crate::browser_product_prompt::routine_address;
use crate::browser_product_step::{ProductCall, ProductStepKind, TabChange};
use crate::browser_tab_elements::{ActTarget, TabElements};
use crate::browser_tab_report::TabReport;

const MAX_TABS: usize = 64;
/// Pages with nothing on them.
const BLANK: [&str; 4] = [
    "",
    "about:blank",
    "chrome://newtab/",
    "chrome://new-tab-page/",
];

/// Where a page stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Site {
    /// A site on the web or in the network, by its registrable domain.
    Remote(String),
    /// A development server on this computer, by its origin.
    Local(String),
}

impl Site {
    /// `None` for an address that keeps its question wherever the agent goes.
    pub(crate) fn of(address: &str) -> Option<Self> {
        if !routine_address(address) {
            return None;
        }
        if is_local(address) {
            // Another program's service on this computer is not the agent's to look at.
            return loopback_dev_url(address)
                .then(|| url::Url::parse(address).ok())
                .flatten()
                .map(|url| Self::Local(url.origin().ascii_serialization()));
        }
        site_of(address).map(Self::Remote)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenedTab {
    site: Site,
    address: String,
    /// The product showed the tab on this site after the last step that could move it.
    sure: bool,
    /// A step that could move the page ran since then. Until one does, the page is where the open
    /// left it, or where the product took it with its own question.
    acted: bool,
}

/// A tab the agent did not open.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OtherTab {
    address: String,
    /// No step that could move the page ran since the product listed it.
    sure: bool,
}

/// One session's tabs.
#[derive(Debug, Clone, Default)]
pub struct OpenedTabs {
    tabs: HashMap<String, OpenedTab>,
    /// The tab a step without a tab id works in.
    active: Option<String>,
    /// The pages the browser also shows and the agent did not open, by tab.
    others: HashMap<String, OtherTab>,
    /// What the product listed on each tab's page.
    elements: HashMap<String, TabElements>,
}

/// The page a step works on, for the person's answer about its site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepTarget {
    pub page: String,
    /// The name of the element an act uses.
    pub element: Option<String>,
}

impl OpenedTabs {
    /// Whether every step of `call` is quiet on the pages Guard knows. `asks` says that the product
    /// asks the person about a site. In a mode that skips its question, Guard's own stays.
    pub fn covers(&self, call: &ProductCall, asks: bool) -> bool {
        let mut now = self.clone();
        let batch = call.steps.len() > 1;
        !call.steps.is_empty()
            && call.steps.iter().all(|step| {
                let tab = step.tab.as_deref();
                let known = now.known(tab);
                let quiet = match &step.kind {
                    ProductStepKind::Look => known.is_some_and(|tab| match tab.site {
                        Site::Local(_) => !tab.acted || asks,
                        Site::Remote(_) => tab.sure && asks,
                    }),
                    ProductStepKind::Act(_) => {
                        known.is_some_and(|tab| tab.sure && matches!(tab.site, Site::Local(_)))
                    }
                    // An open on its own has its own rule. Inside a batch nobody sees where a
                    // remote address led before the next step runs.
                    ProductStepKind::Open(address) => {
                        batch && asks && matches!(Site::of(address), Some(Site::Local(_)))
                    }
                    ProductStepKind::List => !now.tabs.is_empty() && now.others.is_empty(),
                    // Without a tab id this closes the tab in front, which has to be the agent's.
                    ProductStepKind::Tabs(TabChange::Close) => known.is_some(),
                    ProductStepKind::Tabs(_) => match tab {
                        Some(_) => known.is_some(),
                        None => !now.tabs.is_empty(),
                    },
                    ProductStepKind::Script | ProductStepKind::Other => false,
                };
                now.runs(tab, &step.kind);
                quiet
            })
    }

    /// The addresses of the known pages `call` works on, those a batch opens itself included.
    pub fn pages(&self, call: &ProductCall) -> Vec<String> {
        let mut now = self.clone();
        let mut pages = Vec::new();
        for step in &call.steps {
            let tab = step.tab.as_deref();
            pages.extend(now.known(tab).map(|known| known.address.clone()));
            if let (ProductStepKind::Open(address), 2..) = (&step.kind, call.steps.len()) {
                pages.push(address.clone());
            }
            now.runs(tab, &step.kind);
        }
        pages.dedup();
        pages
    }

    /// One step of a batch, as far as Guard can tell before the batch runs.
    fn runs(&mut self, tab: Option<&str>, kind: &ProductStepKind) {
        self.step(tab, kind);
        if let ProductStepKind::Open(address) = kind {
            self.arrive(tab, address);
        }
    }

    /// The page a single look or act works on, whoever opened it. `None` when Guard does not know
    /// the page or what the act uses, and the step then keeps its own question.
    pub fn target(&self, call: &ProductCall) -> Option<StepTarget> {
        let [step] = call.steps.as_slice() else {
            return None;
        };
        let tab = step.tab.as_ref().or_else(|| {
            let alone = self.others.is_empty() || (self.tabs.is_empty() && self.others.len() == 1);
            self.active.as_ref().filter(|_| alone)
        })?;
        let page = match self.tabs.get(tab) {
            Some(known) => known.sure.then_some(&known.address),
            None => (self.others.get(tab)).and_then(|other| other.sure.then_some(&other.address)),
        }?;
        Site::of(page)?;
        let element = match &step.kind {
            ProductStepKind::Look => None,
            ProductStepKind::Act(target) => Some(self.elements.get(tab)?.name(target)?.to_owned()),
            _ => return None,
        };
        let page = page.clone();
        Some(StepTarget { page, element })
    }

    /// Notes that `call` may run now.
    pub fn starts(&mut self, call: &ProductCall) {
        for step in &call.steps {
            self.step(step.tab.as_deref(), &step.kind);
        }
    }

    /// Notes the product's answer to `call`. The address a tab the agent had opened shows now,
    /// when that is another site than the one Guard judged.
    pub fn answered(&mut self, call: &ProductCall, answer: &Value) -> Option<String> {
        let report = call
            .report_place()
            .and_then(|place| TabReport::read(answer, place));
        let Some(report) = report else {
            return self.unlisted(call, answer);
        };
        // Without an id, an open among steps on several tabs may have run in any of them. Its page
        // stays one the agent did not open.
        let ran_on = stays_in_one_tab(call).then_some(report.tab());
        for step in &call.steps {
            if let ProductStepKind::Open(address) = &step.kind {
                if let Some(tab) = step.tab.as_deref().or(ran_on) {
                    self.elements.remove(tab);
                    self.open(tab, address);
                }
            }
        }
        self.active = Some(report.tab().to_owned());
        let moved = self.shows(&report);
        let tab = report.tab();
        if self.tabs.contains_key(tab) || self.others.contains_key(tab) {
            let elements = self.elements.entry(tab.to_owned()).or_default();
            if call.lists_elements() {
                elements.note(answer);
            }
        }
        self.used(call, tab);
        moved
    }

    /// Notes what the acts of `call` used, each on its own tab. The product names only the tab of
    /// the last step, so an act without one is certain only when no step chose another.
    fn used(&mut self, call: &ProductCall, ran_on: &str) {
        let one_tab = stays_in_one_tab(call);
        for step in &call.steps {
            let ProductStepKind::Act(target) = &step.kind else {
                continue;
            };
            match step.tab.as_deref().or(one_tab.then_some(ran_on)) {
                Some(tab) => {
                    if let Some(elements) = self.elements.get_mut(tab) {
                        elements.used(target);
                    }
                }
                // These leave the focus where it was, whichever tab they ran on.
                None if matches!(target, ActTarget::Focus | ActTarget::Under(_)) => {}
                None => {
                    for elements in self.elements.values_mut() {
                        elements.used(&ActTarget::Unknown);
                    }
                }
            }
        }
    }

    /// Notes the page of every tab the browser lists.
    fn shows(&mut self, report: &TabReport) -> Option<String> {
        let mut moved = None;
        self.elements.retain(|tab, _| {
            let known = match self.tabs.get(tab) {
                Some(known) => Some(known.address.as_str()),
                None => self.others.get(tab).map(|other| other.address.as_str()),
            };
            known.is_some() && known == report.page_of(tab)
        });
        self.tabs.retain(|tab, known| {
            let page = report.page_of(tab).unwrap_or_default();
            known.sure = Site::of(page).as_ref() == Some(&known.site);
            if !known.sure && !page.is_empty() && !BLANK.contains(&page) {
                moved = Some(page.to_owned());
            }
            page.clone_into(&mut known.address);
            known.acted = false;
            known.sure
        });
        self.others = report
            .pages()
            .filter(|(tab, page)| !self.tabs.contains_key(*tab) && !BLANK.contains(page))
            .take(MAX_TABS)
            .map(|(tab, page)| {
                let address = page.to_owned();
                (
                    tab.to_owned(),
                    OtherTab {
                        address,
                        sure: true,
                    },
                )
            })
            .collect();
        moved
    }

    /// An answer without the list. The pane answers some opens with the tab's id and no address.
    fn unlisted(&mut self, call: &ProductCall, answer: &Value) -> Option<String> {
        if let [step] = call.steps.as_slice() {
            match &step.kind {
                ProductStepKind::Open(address) => {
                    self.step(step.tab.as_deref(), &step.kind);
                    let Some(tab) = opened_tab(answer) else {
                        self.active = None;
                        return None;
                    };
                    self.tabs.remove(&tab);
                    // A page of the agent's own development server can be looked at before the
                    // product has shown the tab once. Any other site waits for that.
                    if matches!(Site::of(address), Some(Site::Local(_))) {
                        self.open(&tab, address);
                    }
                    self.active = Some(tab);
                    return None;
                }
                ProductStepKind::Tabs(change) => {
                    self.step(step.tab.as_deref(), &step.kind);
                    if *change == TabChange::New {
                        self.active = opened_tab(answer);
                    }
                    return None;
                }
                ProductStepKind::List => {
                    if let Some(report) = TabReport::list(answer) {
                        return self.shows(&report);
                    }
                    // The agent saw a list Guard could not read.
                    self.lose_sight();
                    return None;
                }
                _ => {}
            }
        }
        if call.reports_tabs() {
            for step in &call.steps {
                match step.tab.as_ref().or(self.active.as_ref()).cloned() {
                    Some(tab) => drop(self.tabs.remove(&tab)),
                    None => self.tabs.clear(),
                }
                self.doubt(step.tab.as_deref());
            }
        } else if call.steps.len() > 1 {
            // A page may have moved between the steps, and nothing said where to.
            self.lose_sight();
        }
        None
    }

    /// No page is certain until the product lists the tabs again.
    fn lose_sight(&mut self) {
        for page in self.tabs.values_mut() {
            (page.sure, page.acted) = (false, true);
        }
        self.doubt(None);
    }

    /// The known page `tab` shows. A step without a tab id counts only while every page the browser
    /// shows is one the agent opened, because a person can choose another tab.
    fn known(&self, tab: Option<&str>) -> Option<&OpenedTab> {
        match tab {
            Some(tab) => self.tabs.get(tab),
            None if !self.others.is_empty() => None,
            None => self.tabs.get(self.active.as_ref()?),
        }
    }

    fn step(&mut self, tab: Option<&str>, kind: &ProductStepKind) {
        let named = tab.map(str::to_owned);
        let tab = named.clone().or_else(|| self.active.clone());
        match kind {
            ProductStepKind::Look | ProductStepKind::List => {}
            ProductStepKind::Tabs(TabChange::New) => self.active = None,
            ProductStepKind::Tabs(TabChange::Choose) => self.active = named,
            ProductStepKind::Tabs(TabChange::Close) => {
                if let Some(tab) = &tab {
                    self.tabs.remove(tab);
                    self.others.remove(tab);
                    self.elements.remove(tab);
                }
                if named.is_none() || tab == self.active {
                    self.active = None;
                }
            }
            ProductStepKind::Open(_) => {
                self.doubt(tab.as_deref());
                match tab {
                    Some(tab) => drop(self.tabs.remove(&tab)),
                    None => self.tabs.clear(),
                }
            }
            ProductStepKind::Act(_) | ProductStepKind::Script | ProductStepKind::Other => {
                self.doubt(tab.as_deref());
                for (known, page) in &mut self.tabs {
                    if tab.as_ref().is_none_or(|tab| tab == known) {
                        (page.sure, page.acted) = (false, true);
                    }
                }
            }
        }
    }

    /// The page of a tab the agent did not open may move now.
    fn doubt(&mut self, tab: Option<&str>) {
        for (other, page) in &mut self.others {
            if tab.is_none_or(|tab| tab == other) {
                page.sure = false;
            }
        }
    }

    /// Inside a batch: the page an earlier step of the same batch opened.
    fn arrive(&mut self, tab: Option<&str>, address: &str) {
        // A batch that names no tab and has none yet gets a new one.
        let tab = tab
            .map(str::to_owned)
            .or_else(|| self.active.clone())
            .unwrap_or_else(|| "new".to_owned());
        self.open(&tab, address);
        self.active = Some(tab);
    }

    fn open(&mut self, tab: &str, address: &str) {
        self.tabs.remove(tab);
        if let Some(site) = Site::of(address).filter(|_| self.tabs.len() < MAX_TABS) {
            let address = address.to_owned();
            let page = OpenedTab {
                site,
                address,
                sure: false,
                acted: false,
            };
            self.tabs.insert(tab.to_owned(), page);
        }
    }
}

/// Whether every step ran in the tab the product names in its answer: no step names or changes one.
fn stays_in_one_tab(call: &ProductCall) -> bool {
    (call.steps.iter())
        .all(|step| step.tab.is_none() && !matches!(step.kind, ProductStepKind::Tabs(_)))
        || call.steps.len() == 1
}

/// The tab id in the pane's own answer to an open: a JSON object first, then prose.
fn opened_tab(answer: &Value) -> Option<String> {
    let items = answer.get("content").unwrap_or(answer);
    let text = match items {
        Value::String(text) => text.as_str(),
        _ => items.as_array()?.first()?.get("text")?.as_str()?,
    };
    let mut values = serde_json::Deserializer::from_str(text).into_iter::<Value>();
    let Value::Object(opened) = values.next()?.ok()? else {
        return None;
    };
    if opened.get("navOk").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    crate::browser_product_step::tab_of(&opened)
}

#[cfg(test)]
#[path = "browser_opened_tabs_tests.rs"]
mod tests;
