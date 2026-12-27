//! Site-bound fill (BPN-T074): the swap of a placeholder for a saved secret, at the protocol.
//!
//! The agent types a placeholder and the driver types it into the page. The driver never holds the
//! value: this module recognises the driver's own typing commands and answers them itself while
//! it types the value. Playwright MCP types the placeholder with a single
//! `Input.insertText`, or one key event per character when asked to type slowly; Chrome DevTools
//! MCP always sends key events (BPN-T007).
//!
//! A swap needs an order: the runtime opens one for an allowed tool call as the call is written to
//! the driver and closes it when the call is answered. Guard types the value itself, with one
//! script that reads the page's site and focus and types in the same step, so the page cannot move
//! in between. The value is typed only on the bound site, and only into a password field, so a
//! screenshot shows dots. From then on the value is removed from every
//! message the browser sends the driver, and a screenshot of a page that shows it is held.

use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::command::{hold_reply, Command};
use crate::scrub::{clean_message, clean_value, keeping_id, Scrub};
use crate::sign_in::{signs_in, Press, SignInWords, SignIns, NOT_THE_FORM};

pub use crate::scrub::MIN_SECRET_CHARS;

const TYPE_TEXT: &str = "Input.insertText";
const KEY_EVENT: &str = "Input.dispatchKeyEvent";
/// Commands whose answer shows the page as a picture, which cannot be searched for the value.
const PICTURES: [&str; 3] = [
    "Page.captureScreenshot",
    "Page.printToPDF",
    "Page.startScreencast",
];

const OTHER_SITE: &str = "this saved secret belongs to another site, so it was not typed";
const NOT_MASKED: &str = "a saved secret is typed only into a password field of the page itself";
const NOT_CONFIRMED: &str = "the page did not confirm that the saved secret was typed";
const NOT_OPEN: &str = "the call that may type this saved secret has ended, so it was not typed";
const SHOWN: &str = "the page shows a saved secret, so it cannot be captured";
const DRAWN: &str = "the page draws a picture next to a filled password field, and Guard cannot \
read what it shows, so it cannot be captured";
const UNCHECKED: &str = "Guard could not check the page for a saved secret";

/// Types a value into the focused element, when the page is on the bound site and the element is
/// an editable password field. One script checks and types, so both see the same document. It is a
/// function of the site and the value, and says what it did.
const TYPE_VALUE: &str = "((site,value)=>{if(location.origin!==site)return 'site';\
let e=document.activeElement;\
while(e&&e.shadowRoot&&e.shadowRoot.activeElement)e=e.shadowRoot.activeElement;\
if(!e||e.localName!=='input'||e.type!=='password'||e.disabled||e.readOnly)return 'field';\
return document.execCommand('insertText',false,value)?'typed':'not typed'})";

/// The text and unmasked field values the page shows, with those of the frames it can read. Text a
/// style sheet puts before or after an element counts, also when it comes from an attribute. So
/// does the address of an image that holds the image itself, which may be a drawing of text.
const SHOWN_TEXT: &str = "(()=>{const out=[];const walk=(root)=>{\
for(const e of root.querySelectorAll('*')){\
if((e.localName==='input'&&e.type!=='password')||e.localName==='textarea')out.push(e.value);\
if(e.localName==='svg')out.push(e.textContent);\
if(e.localName==='img'&&e.currentSrc.startsWith('data:'))out.push(e.currentSrc);\
const back=getComputedStyle(e).backgroundImage;if(back.includes('data:'))out.push(back);\
for(const side of ['::before','::after']){const text=getComputedStyle(e,side).content;\
if(text&&text!=='none'&&text!=='normal'){out.push(text);\
if(text.includes('attr('))for(const a of e.attributes)out.push(a.value)}}\
if(e.shadowRoot){out.push(e.shadowRoot.textContent);walk(e.shadowRoot)}\
if(e.localName==='iframe'||e.localName==='frame'){let d=null;\
try{d=e.contentDocument}catch{}if(d&&d.body){out.push(d.body.innerText);walk(d)}}}};\
if(document.body){out.push(document.body.innerText);walk(document)}return out.join('\\n')})()";

/// Whether a filled password field shares the page with something only a picture shows: a canvas,
/// a video, or an image a script made. An image inside its own address counts when it is wide
/// enough to read text in. A drawing (SVG) counts only when it could show words: when it has a text,
/// style, script or image element, another image inside its own address, a character reference or
/// a declaration. The names of its ids and classes do not count. `SHOWN_TEXT` reads its
/// address as written, so a password spelled another way in it would be missed. An icon made of
/// shapes has none of these. `no` when there is none.
///
/// The hold ends when the field is emptied or the page is left. A page that keeps a drawn copy
/// after that is the site the secret belongs to, and it can send the value anywhere. Holding every
/// later picture of a site with a chart on it would stop ordinary work and protect nothing more.
///
/// A style sheet can show such an image as well: behind, before or after any element.
const DRAWS: &str = "(()=>{let held=false,drawn=false;\
const words=(u)=>{if(!/^data:image\\/svg/i.test(u))return /^(blob|data):/i.test(u);\
try{const at=u.indexOf(',');const body=decodeURIComponent(u.slice(at+1));\
return /[&]|<[!?]|data:|<(?:[^\\s<>\\/:]+:)?(?:text|style|script|foreignobject|image|feimage|use)/i\
.test(\
(/;\\s*base64\\s*$/i.test(u.slice(0,at))?atob(body):body).replace(/^\\s*<\\?xml[^>]*>/i,''))}\
catch{return true}};\
const pictures=(v)=>[...v.matchAll(/url\\(\\s*(?:\"((?:[^\"\\\\]|\\\\.)*)\"|([^)]*))/gi)]\
.map((m)=>(m[1]??m[2]).replace(/\\\\(.)/g,'$1'));\
const styled=(e)=>e.getBoundingClientRect().width>=48&&[null,'::before','::after'].some((side)=>{\
const s=getComputedStyle(e,side);\
return [s.backgroundImage,s.content,s.borderImageSource,s.maskImage,s.listStyleImage]\
.some((v)=>pictures(v||'').some(words))});\
const walk=(root)=>{\
for(const e of root.querySelectorAll('*')){const n=e.localName;\
if(n==='input'&&e.type==='password'&&e.value)held=true;\
if((n==='canvas'||n==='video'||(n==='img'&&words(e.currentSrc)\
&&(e.width>=48||e.currentSrc.startsWith('blob:'))))\
&&e.getClientRects().length)drawn=true;\
if(!drawn&&styled(e))drawn=true;\
if(e.shadowRoot)walk(e.shadowRoot);\
if(n==='iframe'||n==='frame'){let d=null;try{d=e.contentDocument}catch{}if(d)walk(d)}}};\
walk(document);return held&&drawn?'yes':'no'})()";

/// One saved secret an allowed call may type.
pub struct FillOrder {
    /// What the agent typed, whole: `{{guard:<name>}}`.
    pub placeholder: String,
    /// The origin the secret is bound to.
    pub site: String,
    pub value: Zeroizing<String>,
    /// How many fields of the call name it.
    pub uses: usize,
}

/// What became of one order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filled {
    pub placeholder: String,
    /// How many fields received the value.
    pub times: usize,
}

struct Open {
    call: String,
    orders: Vec<(FillOrder, usize)>,
}

#[derive(Default)]
struct State {
    open: Vec<Open>,
    /// The start of a placeholder typed so far, kept from the page.
    typed: String,
    /// Keys whose press was kept from the page and whose release must be too.
    held_keys: Vec<String>,
    /// Every secret typed so far, or about to be.
    scrubs: Vec<Scrub>,
    /// The site each of them was typed on, by its place in `scrubs`. A name that is used again
    /// for another value does not bring the first value to the new site.
    sites: Vec<(usize, String)>,
    /// Typed passwords whose sign-in button may be pressed.
    sign_ins: SignIns,
}

/// The orders and typed secrets of one relay.
#[derive(Default)]
pub struct Fills {
    state: Mutex<State>,
}

/// What to do with a command the decider forwards.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Not a fill's: forward it as it is.
    Pass,
    /// Answer the driver with this and send the browser nothing.
    Answer(String),
    /// Send the browser this instead.
    Send(String),
}

/// Asks the page of a session to evaluate an expression; `None` when it gives no text in time.
pub(crate) type Ask<'a> = dyn Fn(Option<&str>, &str) -> Option<String> + 'a;

impl Fills {
    /// Opens the orders of the allowed call `call`, which is being written to the driver now.
    pub fn open(&self, call: &str, orders: Vec<FillOrder>) {
        let mut state = self.lock();
        state.open.retain(|open| open.call != call);
        state.open.push(Open {
            call: call.to_owned(),
            orders: orders.into_iter().map(|order| (order, 0)).collect(),
        });
    }

    /// Closes the call's orders; what became of each.
    pub fn close(&self, call: &str) -> Vec<Filled> {
        let mut state = self.lock();
        state.sign_ins.disarm(call);
        let Some(index) = state.open.iter().position(|open| open.call == call) else {
            return Vec::new();
        };
        let open = state.open.remove(index);
        if state.open.is_empty() {
            state.typed.clear();
            state.held_keys.clear();
        }
        open.orders
            .into_iter()
            .map(|(order, times)| Filled {
                placeholder: order.placeholder,
                times,
            })
            .collect()
    }

    /// Whether Guard typed a password on `site` whose sign-in button was not pressed yet.
    pub fn typed_on(&self, site: Option<&str>) -> bool {
        self.lock().sign_ins.waits_on(site)
    }

    /// Lets the allowed call `call` press the sign-in button of a form Guard filled, and only that.
    pub fn arm(&self, call: &str, words: SignInWords) {
        self.lock().sign_ins.arm(call, words);
    }

    /// Replaces every typed secret in `value`, a message on its way to the agent.
    pub fn clean(&self, value: &mut Value) {
        let state = self.lock();
        keeping_id(value, |value| {
            clean_value(&state.scrubs.iter().collect::<Vec<_>>(), value)
        });
    }

    /// Whether Guard typed a secret somewhere, but not on the site `own_site` accepts.
    pub fn typed_for_another(&self, own_site: impl Fn(&str) -> bool) -> bool {
        let state = self.lock();
        let own = |index| {
            let here = |(typed, site): &(usize, String)| *typed == index && own_site(site);
            state.sites.iter().any(here)
        };
        (0..state.scrubs.len()).any(|index| !own(index))
    }

    /// `address` with the typed secrets it carries written as their placeholders. `None` when it
    /// carries none, or only secrets that were typed on the site it leads to (`own_site`).
    pub fn carried(&self, address: &str, own_site: impl Fn(&str) -> bool) -> Option<String> {
        let state = self.lock();
        let foreign = |(index, scrub): &(usize, &Scrub)| {
            let own = |(typed, site): &(usize, String)| typed == index && own_site(site);
            scrub.holds(address) && !state.sites.iter().any(own)
        };
        state.scrubs.iter().enumerate().find(foreign)?;
        let mut written = Value::String(address.to_owned());
        clean_value(&state.scrubs.iter().collect::<Vec<_>>(), &mut written);
        written.as_str().map(str::to_owned)
    }

    /// `message` from the browser without any typed secret; `None` when it holds none.
    pub(crate) fn clean_message(&self, message: &str) -> Option<String> {
        clean_message(&self.lock().scrubs, message)
    }

    /// Decides what the browser gets for a command the decider forwards.
    pub(crate) fn step(&self, command: &Command, page_site: Option<&str>, ask: &Ask<'_>) -> Step {
        if PICTURES.contains(&command.method.as_str()) {
            return self.picture(command, ask);
        }
        let press = self.lock().sign_ins.press(command);
        match press {
            Press::Other => {}
            Press::Check(script, words)
                if signs_in(
                    ask(command.session_id.as_deref(), &script).as_deref(),
                    words,
                ) =>
            {
                return Step::Pass;
            }
            Press::Check(..) | Press::Refused => {
                return Step::Answer(hold_reply(command, NOT_THE_FORM));
            }
        }
        let order = {
            let mut state = self.lock();
            if state.open.is_empty() {
                return Step::Pass;
            }
            match state.type_on(command) {
                Typed::Other => return Step::Pass,
                Typed::Part => return done(command),
                Typed::Kept(text) => return Step::Send(typing(command, &text)),
                Typed::Whole(order) => order,
            }
        };
        self.swap(command, order, page_site, ask)
    }

    fn swap(
        &self,
        command: &Command,
        order: Whole,
        page_site: Option<&str>,
        ask: &Ask<'_>,
    ) -> Step {
        let refuse = |reason: &str| Step::Answer(hold_reply(command, reason));
        if page_site != Some(order.site.as_str()) {
            return refuse(OTHER_SITE);
        }
        if !self.lock().reserve(&order) {
            return refuse(NOT_OPEN);
        }
        // The lock is not held here: the page's answer arrives through `clean_message`.
        let script = Zeroizing::new(format!(
            "{TYPE_VALUE}({},{})",
            Value::from(order.site.as_str()),
            *Zeroizing::new(Value::from(order.value.as_str()).to_string()),
        ));
        let reason = match ask(command.session_id.as_deref(), &script).as_deref() {
            Some("typed") => {
                let session = command.session_id.as_deref();
                let mut state = self.lock();
                state.sign_ins.typed(session, &order.site, &order.value);
                return done(command);
            }
            Some("site") => OTHER_SITE,
            Some("field") => NOT_MASKED,
            Some("not typed") => NOT_CONFIRMED,
            // The page may have typed it and answered too late, so the use stays spent.
            _ => return refuse(NOT_CONFIRMED),
        };
        self.lock().give_back(&order);
        refuse(reason)
    }

    /// Holds a picture of a page that shows a typed secret, or may show one where Guard cannot read.
    fn picture(&self, command: &Command, ask: &Ask<'_>) -> Step {
        if self.lock().scrubs.is_empty() {
            return Step::Pass;
        }
        let hold = |reason: &str| Step::Answer(hold_reply(command, reason));
        match ask(command.session_id.as_deref(), SHOWN_TEXT) {
            None => hold(UNCHECKED),
            Some(shown) if self.lock().scrubs.iter().any(|scrub| scrub.holds(&shown)) => {
                hold(SHOWN)
            }
            Some(_) => match ask(command.session_id.as_deref(), DRAWS).as_deref() {
                None => hold(UNCHECKED),
                Some("no") => Step::Pass,
                Some(_) => hold(DRAWN),
            },
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A placeholder typed to its end, with a copy of its order.
struct Whole {
    placeholder: String,
    site: String,
    value: Zeroizing<String>,
}

enum Typed {
    /// Nothing to do with a placeholder.
    Other,
    /// Part of one, kept from the page.
    Part,
    /// Typing that began like a placeholder and is not one: all of it goes to the page.
    Kept(String),
    Whole(Whole),
}

impl State {
    /// Counts one use of `order` and learns its value; false when no call may type it any more.
    /// The value is known before it leaves Guard, so no answer to it can pass unscrubbed. An earlier
    /// value of the same name stays known: the page may still hold it.
    fn reserve(&mut self, order: &Whole) -> bool {
        let Some((_, times)) = self
            .orders(&order.placeholder)
            .find(|(known, times)| *times < known.uses)
        else {
            return false;
        };
        *times += 1;
        let known = |scrub: &Scrub| scrub.is_for(&order.placeholder, &order.value);
        let index = self.scrubs.iter().position(known).unwrap_or_else(|| {
            self.scrubs
                .push(Scrub::new(&order.placeholder, &order.value));
            self.scrubs.len() - 1
        });
        let site = (index, order.site.clone());
        if !self.sites.contains(&site) {
            self.sites.push(site);
        }
        true
    }

    /// Takes back a use whose value the page did not take.
    fn give_back(&mut self, order: &Whole) {
        if let Some((_, times)) = self
            .orders(&order.placeholder)
            .find(|(_, times)| *times > 0)
        {
            *times -= 1;
        }
    }

    fn orders<'a>(
        &'a mut self,
        placeholder: &'a str,
    ) -> impl Iterator<Item = &'a mut (FillOrder, usize)> {
        self.open
            .iter_mut()
            .flat_map(|open| open.orders.iter_mut())
            .filter(move |(known, _)| known.placeholder == placeholder)
    }

    /// Reads one typing command against the placeholders still to be filled.
    fn type_on(&mut self, command: &Command) -> Typed {
        let text = |field: &str| command.params.get(field).and_then(Value::as_str);
        let key = text("key").unwrap_or_default();
        let press = match command.method.as_str() {
            TYPE_TEXT => false,
            KEY_EVENT if text("type") == Some("keyUp") => {
                let held = self.held_keys.iter().position(|held| held == key);
                return held.map_or(Typed::Other, |index| {
                    self.held_keys.remove(index);
                    Typed::Part
                });
            }
            KEY_EVENT => true,
            _ => return Typed::Other,
        };
        let Some(text) = text("text").filter(|text| !text.is_empty()) else {
            return Typed::Other;
        };
        let typed = format!("{}{text}", self.typed);
        let next = self
            .open
            .iter()
            .flat_map(|open| &open.orders)
            .filter(|(order, times)| *times < order.uses)
            .find(|(order, _)| order.placeholder.starts_with(&typed));
        let Some((order, _)) = next else {
            let kept = !self.typed.is_empty();
            self.typed.clear();
            return if kept {
                Typed::Kept(typed)
            } else {
                Typed::Other
            };
        };
        let whole = (order.placeholder == typed).then(|| Whole {
            placeholder: order.placeholder.clone(),
            site: order.site.clone(),
            value: order.value.clone(),
        });
        if press {
            self.held_keys.push(key.to_owned());
        }
        match whole {
            Some(whole) => {
                self.typed.clear();
                Typed::Whole(whole)
            }
            None => {
                self.typed = typed;
                Typed::Part
            }
        }
    }
}

/// The command that types `text` in place of `command`, under its id.
fn typing(command: &Command, text: &str) -> String {
    let mut typed = json!({
        "id": command.id,
        "method": TYPE_TEXT,
        "params": {"text": text},
    });
    if let Some(session) = &command.session_id {
        typed["sessionId"] = Value::from(session.as_str());
    }
    typed.to_string()
}

/// The answer a typing command gets when it did what it should.
fn done(command: &Command) -> Step {
    let mut reply = json!({"id": command.id, "result": {}});
    if let Some(session) = &command.session_id {
        reply["sessionId"] = Value::from(session.as_str());
    }
    Step::Answer(reply.to_string())
}
