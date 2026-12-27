//! Whether an open page needs a person: a code from a second device, a passkey, a company sign-in
//! or a captcha.
//!
//! Guard looks at how the page is built, never at what it says: which kinds of field are in view
//! and which site a large frame comes from. So a page cannot call the person with words alone.

use std::path::Path;

use guard_command::browser_leak_address::{is_local, site_of};
use serde::Deserialize;

use crate::browser_live::turn::Reason;

/// Runs in every open page and in every frame of another site. It answers with yes and no, the
/// page's own address without its path, and the hosts of large frames. No text and no value.
pub(super) const LOOK: &str = r#"(() => {
  const inView = (element, width, height) => {
    const box = element.getBoundingClientRect();
    const style = getComputedStyle(element);
    return box.width >= width && box.height >= height && box.right > 0 && box.bottom > 0
      && box.left < window.innerWidth && box.top < window.innerHeight
      && style.visibility === 'visible' && style.display !== 'none' && Number(style.opacity) > 0;
  };
  const roots = [document];
  for (let i = 0; i < roots.length && roots.length < 50; i += 1) {
    let left = 5000;
    for (const element of roots[i].querySelectorAll('*')) {
      if ((left -= 1) < 0) break;
      if (element.shadowRoot) roots.push(element.shadowRoot);
    }
  }
  const all = (selector) => roots.flatMap((root) => [...root.querySelectorAll(selector)]);
  const fields = window.innerWidth < 50 || window.innerHeight < 20 ? [] : all('input')
    .filter((field) => !field.disabled && inView(field, 8, 8));
  const purpose = (field) => (field.getAttribute('autocomplete') || '').toLowerCase().split(/\s+/);
  const passkeys = fields.filter((field) => purpose(field).includes('webauthn'));
  const frames = all('iframe').filter((frame) => inView(frame, 250, 250)).slice(0, 20);
  return JSON.stringify({
    origin: location.origin,
    code: fields.some((field) => purpose(field).includes('one-time-code')),
    passkey: passkeys.length > 0,
    named: passkeys.some((field) => field.value !== ''),
    password: fields.some((field) => field.type === 'password'),
    account: fields.some((field) => field.type === 'email' || purpose(field).includes('username')),
    frames: frames.map((frame) => {
      try {
        const from = new URL(frame.src, location.href);
        // The same site also serves maps, videos and documents.
        const google = /(^|\.)google\.com$/.test(from.hostname);
        return google && !from.pathname.startsWith('/recaptcha/') ? '' : from.origin;
      } catch { return ''; }
    }),
  });
})()"#;

/// The sites that sign people in for a company.
const COMPANY_SIGN_INS: [&str; 10] = [
    "accounts.google.com",
    "login.microsoftonline.com",
    "login.microsoftonline.us",
    "okta.com",
    "oktapreview.com",
    "okta-emea.com",
    "onelogin.com",
    "pingone.com",
    "pingidentity.com",
    "jumpcloud.com",
];
/// The site that asks for a second device on behalf of others.
const SECOND_FACTORS: [&str; 1] = ["duosecurity.com"];
/// The sites that show a captcha in a frame. Its small checkbox is not a puzzle, so only a large
/// frame counts.
const CAPTCHAS: [&str; 6] = [
    "google.com",
    "recaptcha.net",
    "hcaptcha.com",
    "arkoselabs.com",
    "funcaptcha.com",
    "captcha-delivery.com",
];

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    pub(super) origin: String,
    /// A field for a one-time code.
    pub(super) code: bool,
    /// A field that offers a passkey.
    pub(super) passkey: bool,
    /// That field has a user name in it.
    pub(super) named: bool,
    pub(super) password: bool,
    /// A field for a user name or an email address.
    pub(super) account: bool,
    /// Where the large frames come from.
    pub(super) frames: Vec<String>,
}

impl Page {
    pub(super) fn read(answer: &str) -> Option<Self> {
        serde_json::from_str(answer).ok()
    }

    /// A service where people sign in for other sites.
    pub(super) fn is_a_company_sign_in(&self) -> bool {
        is_one_of(&self.origin, &COMPANY_SIGN_INS)
    }

    /// What a person has to do here. A company sign-in and a passkey count only without a saved
    /// password for the site: with one the agent can sign in itself.
    fn needs(&self, saved_password: bool) -> Option<Reason> {
        if self.code || is_one_of(&self.origin, &SECOND_FACTORS) {
            return Some(Reason::SecondFactor);
        }
        if self.shows_a_captcha() {
            return Some(Reason::Captcha);
        }
        if saved_password {
            return None;
        }
        if is_one_of(&self.origin, &COMPANY_SIGN_INS) && (self.password || self.account) {
            return Some(Reason::CompanyLogin);
        }
        // Many sign-in pages offer a passkey next to a password or before a name was given. Only
        // one that has the name and shows no password waits for the passkey.
        (self.passkey && self.named && !self.password).then_some(Reason::Passkey)
    }

    fn shows_a_captcha(&self) -> bool {
        self.frames
            .iter()
            // A site's own frame is no captcha of another service.
            .filter(|frame| site_of(frame) != site_of(&self.origin))
            .any(|frame| is_one_of(frame, &CAPTCHAS))
    }

    /// Whether the page still has something of a sign-in, so that a turn is not over.
    pub(super) fn is_a_sign_in(&self) -> bool {
        self.asks_for_a_sign_in() || self.is_a_company_sign_in()
    }

    /// Whether the page waits for something the person signs in with. A company's sign-in page left
    /// open afterwards does not.
    pub(super) fn asks_for_a_sign_in(&self) -> bool {
        self.password || self.needs(false).is_some()
    }
}

/// Whether `host` is a service where people sign in for other sites.
pub(super) fn signs_in_for_others(host: &str) -> bool {
    is_one_of(&format!("https://{host}"), &COMPANY_SIGN_INS)
}

/// Whether `origin` is one of `hosts` or under one of them.
fn is_one_of(origin: &str, hosts: &[&str]) -> bool {
    let Some(host) = origin.strip_prefix("https://") else {
        return false;
    };
    let host = host.split(':').next().unwrap_or(host);
    hosts.iter().any(|known| {
        host.strip_suffix(known)
            .is_some_and(|before| before.is_empty() || before.ends_with('.'))
    })
}

/// What a person has to do on the open pages, and the site it is for. A page of this computer
/// never calls anybody: it is the agent's own work.
pub(super) fn needs_a_person(
    pages: &[Option<Page>],
    guard_home: &Path,
) -> Option<(Reason, String)> {
    let saved: Vec<String> = crate::browser_secrets::entries(guard_home)
        .unwrap_or_default()
        .iter()
        .map(|entry| entry.site.clone())
        .collect();
    pages.iter().flatten().find_map(|page| {
        let site = site_of(&page.origin)?;
        let reason = page.needs(saved.contains(&page.origin))?;
        let own =
            is_local(&page.origin) || crate::browser_leak::inside::on_this_computer(&page.origin);
        (!own).then_some((reason, site))
    })
}
