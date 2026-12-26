//! The closed lists behind the read-only proof (`browser_script_reads.rs`).
//!
//! A word that is not here makes a script unproven, so a new word needs a reason. Kept out on
//! purpose:
//!
//! - `value` and `defaultValue`: a password field has one;
//! - `parentNode`, `ownerDocument`, `getRootNode`: they lead to the document as a value, and the
//!   document carries its `location`;
//! - `Object.values`, `Object.entries`: a framework hangs its handlers on elements, and these would
//!   hand them out to be called;
//! - `call`, `apply`, `bind`, `prototype`: they run a listed function on another object;
//! - `add`, `append`, `normalize`: harmless on a set or a text, a change on an element;
//! - `console`: error reporting on many pages sends what it is given.

/// Reads of an element, a list, a text or a date, and functions that only compute.
const PROPERTIES: &[&str] = &[
    // Elements.
    "alt",
    "ariaLabel",
    "checked",
    "childElementCount",
    "childNodes",
    "children",
    "className",
    "clientHeight",
    "clientLeft",
    "clientTop",
    "clientWidth",
    "closest",
    "colSpan",
    "complete",
    "contains",
    "currentSrc",
    "disabled",
    "elements",
    "firstChild",
    "firstElementChild",
    "getAttribute",
    "getAttributeNames",
    "getBoundingClientRect",
    "getClientRects",
    "getElementsByClassName",
    "getElementsByTagName",
    "getPropertyValue",
    "hasAttribute",
    "hasAttributes",
    "hasChildNodes",
    "href",
    "id",
    "innerHTML",
    "innerText",
    "isConnected",
    "item",
    "lang",
    "lastChild",
    "lastElementChild",
    "localName",
    "matches",
    "name",
    "naturalHeight",
    "naturalWidth",
    "nextElementSibling",
    "nextSibling",
    "nodeName",
    "nodeType",
    "nodeValue",
    "offsetHeight",
    "offsetLeft",
    "offsetParent",
    "offsetTop",
    "offsetWidth",
    "options",
    "outerHTML",
    "parentElement",
    "placeholder",
    "previousElementSibling",
    "previousSibling",
    "querySelector",
    "querySelectorAll",
    "readOnly",
    "rel",
    "required",
    "role",
    "rowIndex",
    "rows",
    "cells",
    "scrollHeight",
    "scrollLeft",
    "scrollTop",
    "scrollWidth",
    "selected",
    "selectedIndex",
    "shadowRoot",
    "src",
    "style",
    "tabIndex",
    "tagName",
    "target",
    "text",
    "textContent",
    "title",
    "type",
    // Boxes and styles.
    "backgroundColor",
    "bottom",
    "color",
    "cssText",
    "display",
    "fontFamily",
    "fontSize",
    "fontWeight",
    "height",
    "left",
    "lineHeight",
    "margin",
    "opacity",
    "overflow",
    "padding",
    "position",
    "right",
    "top",
    "visibility",
    "width",
    "x",
    "y",
    "zIndex",
    // Lists, sets and maps.
    "at",
    "concat",
    "entries",
    "every",
    "filter",
    "find",
    "findIndex",
    "findLast",
    "flat",
    "flatMap",
    "forEach",
    "get",
    "has",
    "includes",
    "indexOf",
    "join",
    "keys",
    "lastIndexOf",
    "length",
    "map",
    "reduce",
    "reduceRight",
    "size",
    "slice",
    "some",
    "values",
    // Text and patterns.
    "charAt",
    "charCodeAt",
    "codePointAt",
    "endsWith",
    "exec",
    "groups",
    "index",
    "localeCompare",
    "match",
    "matchAll",
    "padEnd",
    "padStart",
    "repeat",
    "replace",
    "replaceAll",
    "search",
    "split",
    "startsWith",
    "substr",
    "substring",
    "test",
    "toLowerCase",
    "toUpperCase",
    "trim",
    "trimEnd",
    "trimStart",
    // Numbers, dates, addresses, errors and timings.
    "duration",
    "getDate",
    "getFullYear",
    "getMonth",
    "getTime",
    "hash",
    "host",
    "hostname",
    "message",
    "origin",
    "pathname",
    "port",
    "protocol",
    "searchParams",
    "startTime",
    "stack",
    "toFixed",
    "toISOString",
    "toLocaleString",
    "toString",
    "transferSize",
];

/// Functions that change the list they are called on. A script can only reach lists of its own, as
/// long as it calls the function there and then.
const LIST_CHANGES: &[&str] = &[
    "pop", "push", "reverse", "set", "shift", "sort", "splice", "unshift",
];

/// Names the browser gives every page that only compute.
const FUNCTIONS: &[&str] = &[
    "Boolean",
    "Infinity",
    "NaN",
    "Number",
    "String",
    "decodeURIComponent",
    "encodeURI",
    "encodeURIComponent",
    "getComputedStyle",
    "isFinite",
    "isNaN",
    "parseFloat",
    "parseInt",
    "undefined",
];

const CLASSES: &[&str] = &[
    "Array",
    "Date",
    "Map",
    "RegExp",
    "Set",
    "URL",
    "URLSearchParams",
];

pub(super) const LOCATION_PARTS: &[&str] = &[
    "hash", "host", "hostname", "href", "origin", "pathname", "port", "protocol", "search",
];

/// Browser objects that are only ever used one listed part at a time.
const OBJECTS: &[(&str, &[&str])] = &[
    ("Array", &["from", "isArray", "of"]),
    ("Date", &["now", "parse"]),
    ("JSON", &["parse", "stringify"]),
    (
        "Math",
        &[
            "abs", "ceil", "floor", "max", "min", "pow", "round", "sqrt", "trunc",
        ],
    ),
    ("Object", &["fromEntries", "keys"]),
    (
        "document",
        &[
            "URL",
            "activeElement",
            "body",
            "characterSet",
            "compatMode",
            "contentType",
            "documentElement",
            "elementFromPoint",
            "elementsFromPoint",
            "forms",
            "getElementById",
            "getElementsByClassName",
            "getElementsByName",
            "getElementsByTagName",
            "head",
            "hidden",
            "images",
            "lastModified",
            "links",
            "location",
            "querySelector",
            "querySelectorAll",
            "readyState",
            "referrer",
            "scripts",
            "scrollingElement",
            "title",
            "visibilityState",
        ],
    ),
    ("location", LOCATION_PARTS),
    (
        "navigator",
        &["language", "languages", "onLine", "platform", "userAgent"],
    ),
    (
        "performance",
        &["getEntriesByName", "getEntriesByType", "now"],
    ),
    (
        "window",
        &[
            "devicePixelRatio",
            "document",
            "getComputedStyle",
            "innerHeight",
            "innerWidth",
            "location",
            "outerHeight",
            "outerWidth",
            "pageXOffset",
            "pageYOffset",
            "scrollX",
            "scrollY",
        ],
    ),
];

/// What a script on the agent's own local app may use on top of the reads: the acts of a person.
const ACTS: &[&str] = &[
    "blur",
    "checked",
    "click",
    "dispatchEvent",
    "focus",
    "json",
    "ok",
    "requestSubmit",
    "reset",
    "select",
    "selected",
    "selectedIndex",
    "status",
    "submit",
    "then",
    "value",
];
const FIELDS: &[&str] = &[
    "checked",
    "scrollLeft",
    "scrollTop",
    "selected",
    "selectedIndex",
    "value",
];
const EVENTS: &[&str] = &[
    "Event",
    "FocusEvent",
    "InputEvent",
    "KeyboardEvent",
    "MouseEvent",
    "PointerEvent",
];

pub(super) fn is_act(name: &str) -> bool {
    ACTS.contains(&name) || FIELDS.contains(&name)
}

pub(super) fn is_field(name: &str) -> bool {
    FIELDS.contains(&name)
}

pub(super) fn is_event(name: &str) -> bool {
    EVENTS.contains(&name)
}

pub(super) fn is_storage(name: &str) -> bool {
    matches!(name, "localStorage" | "sessionStorage")
}

pub(super) fn is_storage_call(object: &str, name: &str) -> bool {
    is_storage(object) && matches!(name, "clear" | "getItem" | "removeItem" | "setItem")
}

pub(super) fn is_property(name: &str) -> bool {
    PROPERTIES.contains(&name)
}

pub(super) fn changes_list(name: &str) -> bool {
    LIST_CHANGES.contains(&name)
}

pub(super) fn is_function(name: &str) -> bool {
    FUNCTIONS.contains(&name)
}

pub(super) fn is_class(name: &str) -> bool {
    CLASSES.contains(&name)
}

/// The parts of the browser object `name` a proven script may use.
pub(super) fn object_parts(name: &str) -> Option<&'static [&'static str]> {
    OBJECTS
        .iter()
        .find(|(object, _)| *object == name)
        .map(|(_, parts)| *parts)
}
