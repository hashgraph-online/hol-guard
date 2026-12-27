use super::{only_reads_page, stays_on_page};

fn proven(scripts: &[&str]) {
    for script in scripts {
        assert!(only_reads_page(script), "should be proven: {script}");
    }
}

fn unproven(scripts: &[&str]) {
    for script in scripts {
        assert!(!only_reads_page(script), "should not be proven: {script:?}");
    }
}

#[test]
fn ordinary_reads_are_proven() {
    proven(&[
        "document.title",
        "location.href",
        "window.location.pathname + document.location.search",
        "document.querySelector('h1')?.textContent.trim()",
        "document.querySelectorAll('.row').length",
        "[...document.querySelectorAll('a')].map(a => ({ text: a.innerText, href: a.href }))",
        "Array.from(document.querySelectorAll('li'), (item, at) => `${at}: ${item.textContent}`)",
        "JSON.stringify({ w: window.innerWidth, h: window.innerHeight, path: location.pathname })",
        "getComputedStyle(document.body).fontSize",
        "(() => {\n  const rows = [...document.querySelectorAll('tr')]\n  // skip the head\n  \
         return rows.slice(1).map(row => row.cells[0].innerText)\n})()",
        "(function () { var out = []; for (var i = 0; i < 3; i++) { out.push(i); } return out; })()",
        "(() => { const list = document.images; let seen = 0; for (let i = 0; i < list.length; i++) \
         { if (list[i].complete) seen++; } return { seen, last: list[list.length - 1].src }; })()",
        "(() => { const { width, height } = document.body.getBoundingClientRect(); \
         return width / height; })()",
        "(() => { try { return document.forms[0].name } catch (error) { return error.message } })()",
        "document.body.innerText.match(/order\\s+(\\d+)/i)?.[1]",
        "(() => { function size(el) { return el.children.length } return size(document.body) })()",
        "(async () => { return document.readyState })()",
        "(() => { async function size() { return document.links.length } return size() })()",
        "performance.getEntriesByType('resource').filter(entry => entry.duration > 500).length",
        "(() => { const m = new Map(); m.set('a', 1); return m.get('a') })()",
    ]);
}

#[test]
fn a_forbidden_effect_is_never_proven() {
    unproven(&[
        // Network.
        "fetch('/api/me')",
        "window.fetch('/x')",
        "new XMLHttpRequest()",
        "navigator.sendBeacon('/x', document.title)",
        "new WebSocket('wss://news.example')",
        "new Image().src = 'https://news.example/x'",
        "import('https://news.example/x.js')",
        // Storage.
        "document.cookie",
        "localStorage.getItem('a')",
        "window.sessionStorage",
        "indexedDB.open('a')",
        // Events.
        "document.querySelector('button').click()",
        "document.forms[0].submit()",
        "document.body.dispatchEvent(new Event('x'))",
        "document.querySelector('input').focus()",
        "window.scrollTo(0, 10)",
        "setTimeout(() => 1, 10)",
        "alert(1)",
        "window.open('https://news.example')",
        // Changes to the page or its address.
        "document.title = 'x'",
        "location = 'https://news.example'",
        "location.href = 'https://news.example'",
        "location.replace('https://news.example')",
        "location.assign('https://news.example')",
        "location.reload()",
        "history.back()",
        "document.body.innerHTML += 'x'",
        "document.body.remove()",
        "document.body.scrollTop++",
        "--document.body.scrollTop",
        "document.body.normalize()",
        "document.querySelector('select').options.add(document.querySelector('option'))",
        "delete document.body.id",
        "total = 1",
        "[document.title] = ['x']",
        "({ a: document.title } = { a: 'x' })",
        "for (document.title of ['x']) {}",
        // Code from text.
        "eval('1')",
        "new Function('return 1')()",
        "[].map.constructor('return 1')()",
        "document.write('x')",
        // Secrets of a form.
        "document.querySelector('input').value",
        // Unknown.
        "app.state",
        "window.app",
        "render()",
        "this",
        "",
        "   // nothing\n",
    ]);
}

#[test]
fn a_name_worked_out_while_running_is_never_proven() {
    unproven(&[
        "document['coo' + 'kie']",
        "document['cookie']",
        "document?.['cookie']",
        "document[`cookie`]",
        "document.coo\\u006bie",
        "document[\"coo\\u006bie\"]",
        "(() => { const k = 'cookie'; return document.body[k] })()",
        "(() => { let i = 0; i = 'click'; return document.body[i] })()",
        "(() => { let i = 0; i += 'click'; return document.body[i]() })()",
        "(() => { for (const k in document.body) { document.body[k] } })()",
        "document.body['id' || 1 - 1]",
        "(({ cookie }) => cookie)(document)",
        "(({ click }) => click)(document.body)",
        "(({ click: go }) => go)(document.body)",
        "(({ 'click': go }) => go)(document.body)",
        "(({ ['click']: go }) => go)(document.body)",
        "(() => { const { click: go } = document.body; return go })()",
        "(() => { const { ...all } = document; return all })()",
    ]);
}

#[test]
fn the_browsers_own_objects_are_never_handed_on() {
    unproven(&[
        "document",
        "window",
        "(l => l.replace('https://news.example'))(location)",
        "(() => { const l = window.location; l.replace('https://news.example') })()",
        "(() => { const l = document.location; return l })()",
        "({ location })",
        "Object.values(document)[0].replace('https://news.example')",
        "Object.values(document.body)[0]",
        "document.documentElement.parentNode",
        "document.body.ownerDocument",
        "(O => O.values(document.body))(Object)",
        "[1].forEach([].push, document.querySelector('select').options)",
        "[].push.call(document.body, 1)",
        "Array.prototype.map",
    ]);
}

#[test]
fn a_name_counts_only_where_it_is_declared() {
    proven(&["(fetch => fetch)(1)"]);
    unproven(&[
        "(fetch => 1)(2); fetch('/x')",
        "[1].map(fetch => 1\n); fetch('/x')",
        "[1].map(fetch => 1, fetch('/x'))",
        "(true ? fetch => 1 : fetch('/x'))",
        "(() => { const f = fetch => 1\nfetch('/x') })()",
        "(() => { let a = 1\nb, fetch\n; return fetch('/x') })()",
        "(() => { if (1) { let fetch = 1 } fetch('/x') })()",
        "(() => { for (const fetch of []) 1\nfetch('/x') })()",
        "(() => { for (const fetch of []) {} fetch('/x') })()",
        "(() => { try {} catch (fetch) {} fetch('/x') })()",
        "(() => { const f = function fetch() {}; fetch('/x') })()",
        "((a = fetch) => a('/x'))()",
        "((a = fetch, b) => fetch('/x'))()",
    ]);
}

#[test]
fn nothing_the_script_declares_stays_on_the_page() {
    unproven(&[
        "var name = 'x'",
        "const total = 1; total",
        "let total = 1",
        "function go() {}",
        "{ function go() {} }",
        "if (1) { var location = 'https://news.example' }",
    ]);
}

#[test]
fn getters_methods_and_classes_are_unproven() {
    unproven(&[
        "({ get x() { return 1 } })",
        "({ x() { return 1 } })",
        "class A {}",
        "(function* () { yield 1 })()",
        "({ __proto__: document.body })",
        "async(1)",
    ]);
}

#[test]
fn text_that_could_be_read_two_ways_is_unproven() {
    unproven(&[
        "1 <!-- document.title\n",
        "document.title --> x",
        "(() => { if (1) /a/.test('x') })()",
        "(() => { {} /a/.test('x') })()",
        "document.title // \u{2028} fetch('/x')",
        "document.title /* never closed",
        "'never closed",
        "`never ${closed",
        "(document.title",
        "document.title)",
        "(document.title]",
        "document.títle",
    ]);
    // Words inside texts, comments and patterns are not names.
    proven(&[
        "/* fetch('/x') */ document.title",
        "document.title.includes('document.cookie')",
        "/fetch\\(/.test(document.title)",
        "/[/]fetch/.test(document.title)",
    ]);
    // `of` separates only in the head of a loop. Elsewhere it is a name, and the slash divides.
    unproven(&[
        "for (; of / fetch(document.title) / 1;) { break; }",
        "var of = 1; of / fetch(document.title) / 1",
        "for (const of = 1; of / fetch(document.title) / 1;) { break; }",
        "for (let i = 0, of = 1; of / fetch(document.title) / 1;) { break; }",
    ]);
    proven(&[
        "for (const x of document.links) { x.href }",
        "for (const [a, b] of [[1, 2]]) { a + b }",
        "for (const { href } of document.links) { href }",
    ]);
    // These are names outside their own places too, so nobody can say what the slash does.
    for word in ["await", "async", "let"] {
        let script = format!("(() => typeof {word} / fetch(document.title) / 1)()");
        assert!(!only_reads_page(&script), "{script}");
    }
    proven(&["(async () => { await null; return document.title })()"]);
    // What a template holds is read as code.
    unproven(&["`${fetch('/x')}`", "`a ${`b ${document.cookie}`}`"]);
}

#[test]
fn a_very_long_script_is_unproven() {
    let long = format!("document.title /*{}*/", "x".repeat(16 * 1024));
    assert!(!only_reads_page(&long));
    let deep = format!("{}1{}", "(".repeat(200), ")".repeat(200));
    assert!(!only_reads_page(&deep));
}

/// The agent's own local app (PRD C5): the acts of a person, and requests to the app itself.
#[test]
fn a_script_on_a_local_app_acts_and_asks_only_its_own_site() {
    for script in [
        "document.querySelector('button').click()",
        "document.querySelector('#agree').checked = true\ndocument.title",
        "document.querySelector('#name').value = 'Blue'\nconst name = document.title\nname",
        "document.body.scrollTop = document.body.scrollHeight",
        "document.querySelector('#name').value = 'Blue kettle'",
        "const box = document.querySelector('#name'); box.value = 'Blue'; box.dispatchEvent(new Event('input', { bubbles: true }))",
        "fetch('/api/items').then((r) => r.json())",
        "localStorage.getItem('theme')",
        "document.title",
    ] {
        assert!(stays_on_page(script), "{script}");
    }
    for script in [
        "fetch('https://collector.example.test/in')",
        "fetch('//collector.example.test/in')",
        "fetch('/\\collector.example.test/in')",
        "fetch('/\t/collector.example.test/in')",
        "fetch(`/${document.title}`)",
        // A base address or a redirect can take these to another site.
        "fetch(`/api/items/${document.title}`)",
        "fetch('/api/items', { method: 'POST', body: document.body.innerText })",
        "document.querySelector('form').requestSubmit()",
        "document.querySelector('form').submit()",
        "document.querySelector('#name').value = document.body.innerText",
        "document.querySelector('#name').value = 'a' + document.title",
        "document.querySelector('#name').value = 'a'\n+ document.title",
        "document.querySelector('#name').value = `${document.title}`",
        "document.querySelector('#name').value = 'a'\nin document.body",
        "document.querySelector('#name').value += 'a'",
        "document.querySelector('#name').value ||= 'a'",
        "document.body.innerHTML >>>= 1",
        "fetch(('/x', document.title))",
        "fetch('/x' && document.title)",
        "fetch(`/x` && document.title)",
        "fetch('/x' ? document.title : 1)",
        "fetch(document.title)",
        "const send = fetch; send(document.title)",
        "var fetch; fetch('https://collector.example.test/in')",
        "{ var fetch; fetch('https://collector.example.test/in') }",
        "const store = localStorage; store.getItem('x')",
        "new Image().src = 'https://collector.example.test/in'",
        "location.href = 'https://collector.example.test/in'",
        "document.querySelector('img').src = document.title",
        "document.body.innerHTML = '<img src=x>'",
        "navigator.sendBeacon('/x', document.title)",
        "window.open('/x')",
        "window['fe' + 'tch']('/x')",
        "document.cookie",
        "eval('1')",
        "import('/x.js')",
    ] {
        assert!(!stays_on_page(script), "{script}");
    }
    // None of the acts is a read.
    unproven(&[
        "document.querySelector('form').requestSubmit()",
        "location.href >>>= 1",
        "document.body.innerHTML >>>= 1",
        "document.querySelector('#name').value = 'Blue kettle'",
        "document.querySelector('#name').value",
        "fetch('/api/items')",
        "localStorage.getItem('theme')",
    ]);
}
