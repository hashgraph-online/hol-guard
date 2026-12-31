//! The same check for the calls and page loads Guard relays (B6).
//!
//! One relayed call is decided several times before it is answered, so [`Relayed::reason`] only
//! looks. [`Relayed::held`] and [`Relayed::ran`] remember what the answer was. The relay and the
//! agent's hook name one session differently. Guard's store pairs the names, and a relayed call is
//! checked against what each of them has seen.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use guard_command::browser_leak_address::site_of;
use guard_command::browser_leak_check::LeakFinding;
use guard_command::browser_leak_step::{Leak, LeakStep};
use guard_contracts::McpToolPolicySubjectV1;
use serde::Deserialize;
use serde_json::{json, Value};

use super::feed::{page_answer, Read};
use super::hook::Call;
use super::{with_sessions, Session, Sessions};
use crate::browser_grant_scope::{arguments_map, session_ref_digest};
use crate::mcp_relay_decide::McpRelayDecideRequestV1;

/// The schema of the resident's answer to a [`Request`].
pub(crate) const RESULT_SCHEMA: &str = "guard-browser-leak-result.v1";

/// One relayed browser or web call.
pub(crate) struct Relayed<'a> {
    guard_home: &'a str,
    key: String,
    call: Call,
    page: Option<&'a str>,
}

impl<'a> Relayed<'a> {
    pub(crate) fn new(
        guard_home: &'a str,
        session: Option<&str>,
        server: &str,
        tool: &str,
        arguments: &Value,
        page: Option<&'a str>,
    ) -> Option<Self> {
        Some(Self {
            guard_home,
            // A call that names no session is checked by its own words alone.
            key: session_ref_digest(session).unwrap_or_default(),
            call: Call::relayed(server, tool, arguments)?,
            page,
        })
    }

    pub(crate) fn of_subject(
        guard_home: &'a str,
        subject: &McpToolPolicySubjectV1,
        page: Option<&'a str>,
    ) -> Option<Self> {
        let artifact = &subject.artifact;
        Self::new(
            guard_home,
            subject.noise_session.as_deref(),
            artifact.metadata.get("server_name")?.as_str()?,
            artifact.command.as_deref()?,
            &Value::Object(arguments_map(&subject.arguments)),
            page,
        )
    }

    pub(crate) fn of_request(request: &'a McpRelayDecideRequestV1) -> Option<Self> {
        Self::new(
            &request.guard_home,
            request.noise_session.as_deref(),
            &request.build.server_name,
            &request.build.tool_name,
            &Value::Object(arguments_map(&request.arguments)),
            request.browser_page.as_ref().map(|page| page.url.as_str()),
        )
    }

    /// Why the call has to stop, or nothing when it does not leak. `allowed` tells what the person
    /// allowed for good, by its key (`browser_leak_key.rs`).
    pub(crate) fn reason(&self, allowed: impl Fn(&str) -> bool) -> Option<String> {
        let leaks = with_names(self.guard_home, &self.key, |sessions, names| {
            self.leaks(sessions, names)
        });
        // The store is read without holding up the other sessions.
        let leaks: Vec<Leak> = leaks
            .into_iter()
            .filter(|leak| {
                !crate::browser_leak_key::of(&leak.finding).is_some_and(|key| allowed(&key))
            })
            .collect();
        with_names(self.guard_home, &self.key, |sessions, names| {
            sessions.with(&names[0], |session| {
                session.judge(&leaks, None).map(|judged| judged.text)
            })
        })
    }

    /// Whether the session read nothing of the person's that could go to the page's site.
    pub(crate) fn in_a_clean_session(&self) -> bool {
        let Some(site) = self.page.and_then(site_of).filter(|_| !self.key.is_empty()) else {
            return false;
        };
        let types = self
            .call
            .steps
            .iter()
            .any(|step| matches!(step.step, LeakStep::Text(_)));
        with_names(self.guard_home, &self.key, |sessions, names| {
            let (mut started, mut holds, mut named) = (false, true, false);
            for name in names {
                sessions.with(name, |session| {
                    started |= session.clean.started();
                    holds &= session.clean.holds_on(&site);
                    named |= asked_for(session, &site);
                });
            }
            // The person sent the agent to this site, so looking around there needs no second
            // question. What the agent types may still come from what it read (D6).
            (started && holds) || (named && !types)
        })
    }

    /// Whether the person's own request names the site the page is on (D6).
    pub(crate) fn is_on_a_requested_site(&self) -> bool {
        let Some(site) = self.page.and_then(site_of).filter(|_| !self.key.is_empty()) else {
            return false;
        };
        with_names(self.guard_home, &self.key, |sessions, names| {
            names
                .iter()
                .any(|name| sessions.with(name, |session| asked_for(session, &site)))
        })
    }

    /// The call was answered with a hold or a card for `reason`.
    pub(crate) fn held(&self, reason: &str) {
        static HELD_CALLS: AtomicU64 = AtomicU64::new(0);
        let call = format!("relay-{}", HELD_CALLS.fetch_add(1, Ordering::Relaxed));
        with_names(self.guard_home, &self.key, |sessions, names| {
            let mut leaks = self.leaks(sessions, names);
            // What the person allowed for good is not what it was held for.
            leaks.retain(|leak| leak.finding.reason() == super::sentence(reason));
            sessions.with(&names[0], |session| session.answer(&leaks, &call));
        });
    }

    /// The call was answered without reaching the browser. The hook reports that answer too, so it has
    /// to know that the relay stands in front of this server, as after a call that ran.
    pub(crate) fn refused(&self) {
        let Some(server) = &self.call.server else {
            return;
        };
        with_names(self.guard_home, &self.key, |sessions, names| {
            for name in names {
                sessions.with(name, |session| session.clean.relayed(server));
            }
        });
    }

    /// The call is let through.
    pub(crate) fn ran(&self) {
        with_names(self.guard_home, &self.key, |sessions, names| {
            for name in names {
                sessions.with(name, |session| {
                    if let Some(page) = self.page {
                        session.pages.set(&self.call.tab, page);
                    }
                    self.call.note(session);
                    if let Some(server) = &self.call.server {
                        session.clean.relayed(server);
                    }
                });
            }
        });
    }

    /// All private text any of the sessions knows comes first. An address one of them was given is
    /// given.
    fn leaks(&self, sessions: &mut Sessions, names: &[String]) -> Vec<Leak> {
        let mut private: Vec<Leak> = Vec::new();
        let mut fewest: Option<Vec<Leak>> = None;
        for name in names {
            let leaks = sessions.with(name, |session| {
                let mut pages = session.pages.clone();
                if let Some(page) = self.page {
                    pages.set(&self.call.tab, page);
                }
                session.leaks.check_steps(&self.call.steps, &pages)
            });
            let (theirs, leaks): (Vec<Leak>, Vec<Leak>) = leaks
                .into_iter()
                .partition(|leak| matches!(leak.finding, LeakFinding::PrivateText { .. }));
            for leak in theirs {
                if !private.contains(&leak) {
                    private.push(leak);
                }
            }
            if fewest.as_ref().is_none_or(|few| leaks.len() < few.len()) {
                fewest = Some(leaks);
            }
        }
        private.extend(fewest.unwrap_or_default());
        private
    }
}

/// Runs `work` with the names of the sessions this one is paired with, its own name first. Only
/// sessions that already have a memory are named beside it.
fn with_names<T>(
    guard_home: &str,
    key: &str,
    work: impl FnOnce(&mut Sessions, &[String]) -> T,
) -> T {
    if key.is_empty() {
        // Calls that name no session must not share a memory.
        return work(&mut Sessions::default(), &[String::new()]);
    }
    let paired = paired(guard_home, key);
    with_sessions(|sessions| {
        let mut names = vec![key.to_owned()];
        names.extend(
            paired
                .into_iter()
                .filter(|name| name != key && sessions.has(name)),
        );
        if names.len() > 1 {
            // The person's request reaches only the hook, and stands for the relay's calls too.
            let mut requests = Vec::new();
            for name in &names {
                requests.extend(sessions.with(name, |session| session.leaks.requests().to_vec()));
            }
            for name in &names {
                sessions.with(name, |session| session.leaks.share_requests(&requests));
            }
        }
        work(sessions, &names)
    })
}

fn paired(guard_home: &str, key: &str) -> Vec<String> {
    if guard_home.is_empty() || key.is_empty() {
        return Vec::new();
    }
    let store = Path::new(guard_home).join(crate::local_store_read::STORE_FILE_NAME);
    let Ok(Some(connection)) = crate::local_store_read::open_read_only(&store) else {
        return Vec::new();
    };
    crate::browser_live::aliases(&connection, key, crate::browser_live::now_unix())
        .map(|names| names.into_iter().collect())
        .unwrap_or_default()
}

/// What the relay tells the resident, or asks it, beside its calls.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) guard_home: String,
    session: String,
    step: Step,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Step {
    /// The browser is about to load a page.
    Load {
        url: String,
        /// A server sent the browser there.
        redirected: bool,
        /// The person has the browser. Where they go says nothing about what the agent saw.
        #[serde(default)]
        persons: bool,
        /// The form the page sends along. Compared, and never kept or told.
        #[serde(default)]
        body: Option<String>,
        /// There is a form, and nobody can read it.
        #[serde(default)]
        unread: bool,
    },
    /// A call the relay forwarded was answered.
    Answer {
        server: String,
        tool: String,
        arguments: Value,
        page: Option<String>,
        text: String,
        picture: bool,
        /// The answer goes on after `text`.
        #[serde(default)]
        cut: bool,
        /// Nothing of the person's is in this browser (`mcp_relay_resident_clean.rs`).
        #[serde(default)]
        clean: bool,
        /// The browser is thrown away afterwards, and only Guard may have signed in with it
        /// (`mcp_relay_resident_first_click.rs`).
        #[serde(default)]
        throwaway: bool,
        /// The one site Guard filled a saved secret on.
        #[serde(default)]
        signed_in: Option<String>,
        /// A page load Guard allowed, not something the agent read. The driver's own answer says
        /// what the browser is and what it showed.
        #[serde(default)]
        load: bool,
    },
}

/// Answers `request`: whether it was recorded, and whether the page load would leak.
pub(crate) fn answer(request: &Request) -> Result<Vec<u8>, String> {
    // As for a call, a name Guard cannot use leaves nothing to remember.
    let key = session_ref_digest(Some(&request.session)).unwrap_or_default();
    let leaves = with_names(&request.guard_home, &key, |sessions, names| {
        // Private text any of the sessions knows counts. An address one of them was given is given.
        let (mut private, mut all) = (false, true);
        for name in names {
            let found = sessions.with(name, |session| request.step.apply(session));
            private |= matches!(found, Some(LeakFinding::PrivateText { .. }));
            all &= found.is_some();
        }
        private || all
    });
    serde_json::to_vec(&json!({
        "schema": RESULT_SCHEMA,
        "recorded": true,
        "leaves": leaves,
    }))
    .map_err(|_| "browser_leak_encoding_failed".to_owned())
}

impl Step {
    fn apply(&self, session: &mut Session) -> Option<LeakFinding> {
        match self {
            Self::Load {
                url,
                redirected,
                persons,
                body,
                unread,
            } => load_leaves(session, url, *redirected, *persons)
                .or_else(|| form_leaves(session, url, body.as_deref(), *unread)),
            Self::Answer {
                server,
                tool,
                arguments,
                page,
                text,
                picture,
                cut,
                clean,
                throwaway,
                signed_in,
                load,
            } => {
                if let Some(call) = Call::relayed(server, tool, arguments) {
                    let read = Read {
                        text: text.clone(),
                        picture: *picture,
                        cut: *cut,
                    };
                    page_answer(session, &call, page.as_deref(), &read, *clean);
                    if *load && !call.stored {
                        return None;
                    }
                    if !throwaway || call.stored {
                        session.clean.end();
                    } else if let Some(site) = signed_in {
                        session.clean.signed_in(site);
                    }
                }
                None
            }
        }
    }
}

/// What loading `url` would leak.
///
/// A page may send its reader on with its own text, as a sign-in does. So text of the page
/// used last does not count, unless the agent wrote that text into an address or a field itself, or
/// its last step was a script: then the page's words are the agent's, and the load is judged like an
/// address the agent wrote.
fn load_leaves(
    session: &mut Session,
    url: &str,
    redirected: bool,
    persons: bool,
) -> Option<LeakFinding> {
    let own = !session.scripted;
    // Only the page the agent used last can have sent it there.
    let from = session.pages.get("").and_then(site_of).filter(|_| own);
    let found = session
        .leaks
        .check_load(url, from.as_deref().unwrap_or_default())
        .filter(|found| matches!(found, LeakFinding::PrivateText { .. }) || (!own && !redirected));
    if found.is_none() && !persons {
        if let Some(site) = from {
            session.leaks.note_link(&site, url);
        }
        session.leaks.note_address(url);
    }
    found
}

/// What the form sent with the load of `url` would leak.
fn form_leaves(
    session: &mut Session,
    url: &str,
    body: Option<&str>,
    unread: bool,
) -> Option<LeakFinding> {
    let from = session.pages.get("").and_then(site_of).unwrap_or_default();
    if unread && session.leaks.may_hide_text(url, &from, session.scripted) {
        return site_of(url).map(|site| LeakFinding::UnknownPart { site });
    }
    session.leaks.check_body(body?, url, session.scripted)
}

/// Whether a request names `site`. Only the product's request field fills `requests`, so a page, a
/// file or a tool's answer that names a site changes nothing.
fn asked_for(session: &Session, site: &str) -> bool {
    session.leaks.requests().iter().any(|request| {
        request
            .split(|letter: char| letter.is_whitespace() || "\"'`<>()[]{},;|".contains(letter))
            .map(|word| {
                word.trim_matches(|letter: char| !letter.is_alphanumeric() && letter != '/')
            })
            // An email address names a mailbox, not a site to visit.
            .filter(|word| word.contains('.') && !word.contains('@'))
            .any(|word| {
                let address = if word.contains("://") {
                    word.to_owned()
                } else {
                    format!("https://{word}")
                };
                site_of(&address).as_deref() == Some(site)
            })
    })
}

#[cfg(test)]
#[path = "browser_leak_relay_tests.rs"]
mod tests;
