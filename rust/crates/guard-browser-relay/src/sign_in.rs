//! The press that sends a sign-in form after Guard typed its password (SBP-T053).
//!
//! The runtime lets an agent press "Sign in" without a card when Guard itself typed the saved
//! password on that page. It arms the call here. The button the agent names proves nothing, so the
//! press is checked where it lands: one script looks at the element under the pointer just before
//! the browser gets the press. The button must send a form on the bound site that goes to that same
//! site and holds the value Guard typed. It must read as a sign-in, and the form may hold no other
//! text than one user name. Whatever else goes with the form, such as a hidden field, a choice, the
//! button's own value or a part of the address, stops it when it names another step.
//!
//! A press that fails the check is not sent and the armed state ends, so the next try asks the
//! person. A fill serves one press.

use serde_json::Value;
use zeroize::Zeroizing;

use crate::command::Command;

const POINTER_EVENT: &str = "Input.dispatchMouseEvent";
const TOUCH_EVENTS: [&str; 3] = [
    "Input.dispatchTouchEvent",
    "Input.emulateTouchFromMouseEvent",
    "Input.synthesizeTapGesture",
];
/// Fills remembered at once, one for each page session. The oldest leaves first.
const MAX_FILLED: usize = 8;

/// Short enough for one held reply, which is cut after 120 characters.
pub(crate) const NOT_THE_FORM: &str =
    "the button may not send this sign-in form, so it was not pressed. Click again and the person \
is asked";

/// Reads the button under a point and the form it sends. It is a function of the site, the typed
/// value and the point. The answer is `no`, or a JSON object with the button's words, the text
/// fields of the form, the path it goes to, and the names and values of all else it sends:
/// the names of the text fields, hidden fields, choices, the button itself and the address's own
/// fields. A form that sends more of these than Guard reads is `no`, and so is a picture button,
/// which also sends the place it was pressed. Properties a page can plant on a form (`<input name=action>`)
/// are not read.
const PRESSED: &str = "((site,value,x,y)=>{if(location.origin!==site)return 'no';\
let e=document.elementFromPoint(x,y);\
while(e&&e.shadowRoot){const i=e.shadowRoot.elementFromPoint(x,y);if(!i||i===e)break;e=i}\
const b=e&&e.closest('button,input');\
if(!b||b.disabled||b.type!=='submit'||!b.form)return 'no';\
const f=b.form;const at=(n,a)=>Element.prototype.getAttribute.call(n,a);\
const to=at(b,'formaction')||at(f,'action')||'';\
let u;try{u=new URL(to,to?document.baseURI:location.href)}catch{return 'no'}\
if(u.origin!==site)return 'no';\
let to_path;try{to_path=decodeURIComponent(u.pathname)}catch{return 'no'}\
let held=0,other=0;const texts=[],hidden=[];\
let sent=0;const sends=(n,v)=>{sent+=v.length;hidden.push(n||'',v)};\
for(const [n,v] of u.searchParams)sends(n,v);\
sends(at(b,'name'),at(b,'value')||'');\
for(const i of b.getRootNode().querySelectorAll('input,textarea,select')){\
if(i.form!==f||i.matches(':disabled')||['submit','image','button','reset'].includes(i.type)||\
(i.type==='checkbox'||i.type==='radio')&&!i.checked)continue;\
const n=at(i,'name');if(at(i,'dirname'))other++;\
if(i.localName==='select'){for(const o of i.selectedOptions)sends(n,o.value);continue}\
if(i.type==='password'||i.type==='file'||i.localName==='textarea'||\
['text','email','tel','url','search','number','date','datetime-local','month','week','time']\
.includes(i.type)){hidden.push(n||'');if(!i.value)continue;\
if(i.type==='file')other++;else if(i.type!=='password')texts.push(i.value);\
else if(i.value===value)held++;else other++}\
else sends(n,i.value)}\
if(held!==1||other||sent>65536)return 'no';\
const name=(b.localName==='input'?b.value:b.innerText)||at(b,'aria-label')||at(b,'alt')||'';\
return JSON.stringify({name:name.trim(),texts,hidden,to:to_path})})";

/// How the runtime reads what the page shows.
#[derive(Clone, Copy)]
pub struct SignInWords {
    /// Whether a button with these words signs in.
    pub button: fn(&str) -> bool,
    /// Whether a text is a plain user name.
    pub user_name: fn(&str) -> bool,
    /// Whether a text names a step that is not a sign-in.
    pub other_step: fn(&str) -> bool,
}

/// A saved password Guard typed.
struct Typed {
    session: Option<String>,
    site: String,
    value: Zeroizing<String>,
}

/// What a command means for an armed press.
pub(crate) enum Press {
    /// Not a press, or no call is armed.
    Other,
    /// A press Guard cannot check.
    Refused,
    /// Ask the page with this script, then settle the press.
    Check(Zeroizing<String>, SignInWords),
}

/// The passwords Guard typed that no press has used yet, and the calls that may press.
#[derive(Default)]
pub(crate) struct SignIns {
    typed: Vec<Typed>,
    armed: Vec<(String, SignInWords)>,
}

impl SignIns {
    /// Guard typed `value` on `site` in the page of `session`.
    pub(crate) fn typed(&mut self, session: Option<&str>, site: &str, value: &str) {
        self.forget(session);
        if self.typed.len() == MAX_FILLED {
            self.typed.remove(0);
        }
        self.typed.push(Typed {
            session: session.map(str::to_owned),
            site: site.to_owned(),
            value: Zeroizing::new(value.to_owned()),
        });
    }

    /// Whether a password typed on `site` waits for its press.
    pub(crate) fn waits_on(&self, site: Option<&str>) -> bool {
        self.typed
            .iter()
            .any(|typed| site.is_none_or(|site| typed.site == site))
    }

    pub(crate) fn arm(&mut self, call: &str, words: SignInWords) {
        self.disarm(call);
        self.armed.push((call.to_owned(), words));
    }

    pub(crate) fn disarm(&mut self, call: &str) {
        self.armed.retain(|(armed, _)| armed != call);
    }

    /// Takes the typed password of the pressed page out, so it serves this press only.
    pub(crate) fn press(&mut self, command: &Command) -> Press {
        let Some((_, words)) = self.armed.last() else {
            return Press::Other;
        };
        let words = *words;
        if TOUCH_EVENTS.contains(&command.method.as_str()) {
            self.typed.clear();
            return Press::Refused;
        }
        let text = |key| command.params.get(key).and_then(Value::as_str);
        if command.method != POINTER_EVENT || text("type") != Some("mousePressed") {
            return Press::Other;
        }
        let session = command.session_id.as_deref();
        let place = self
            .typed
            .iter()
            .position(|typed| typed.session.as_deref() == session);
        let point = |key| command.params.get(key).and_then(Value::as_f64);
        let (Some(place), Some("left"), Some(x), Some(y)) =
            (place, text("button"), point("x"), point("y"))
        else {
            // The held press was not the one that was allowed, so no later one is quiet either.
            self.typed.clear();
            return Press::Refused;
        };
        let typed = self.typed.remove(place);
        Press::Check(
            Zeroizing::new(format!(
                "{PRESSED}({},{},{x},{y})",
                Value::from(typed.site.as_str()),
                *Zeroizing::new(Value::from(typed.value.as_str()).to_string()),
            )),
            words,
        )
    }

    fn forget(&mut self, session: Option<&str>) {
        self.typed
            .retain(|typed| typed.session.as_deref() != session);
    }
}

/// Whether the page's `answer` shows a sign-in button on the form Guard filled.
pub(crate) fn signs_in(answer: Option<&str>, words: SignInWords) -> bool {
    let Some(shown) = answer.and_then(|answer| serde_json::from_str::<Value>(answer).ok()) else {
        return false;
    };
    let named = shown["name"].as_str().is_some_and(words.button);
    let texts = shown["texts"].as_array();
    let plain = texts.is_some_and(|texts| {
        texts.len() <= 1
            && texts
                .iter()
                .all(|text| text.as_str().is_some_and(words.user_name))
    });
    let steps = shown["hidden"].as_array().is_some_and(|hidden| {
        let other = |text: &Value| text.as_str().is_none_or(words.other_step);
        !hidden.iter().any(other)
    });
    let goes_to_a_step = shown["to"]
        .as_str()
        .is_none_or(|path| path.split('/').any(words.other_step));
    named && plain && steps && !goes_to_a_step
}
