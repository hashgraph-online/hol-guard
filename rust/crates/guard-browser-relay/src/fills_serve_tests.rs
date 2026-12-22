//! A saved secret end to end through the relay: the browser gets it, the driver never does.

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::fills::{FillOrder, Fills};
use crate::frame::Sender;
use crate::handshake::{parse_request, upgrade_response, Request};
use crate::http::read_head;
use crate::message::Message;
use crate::serve::{DeciderFactory, Relay, RelayConfig};
use crate::serve_tests::{open, read_message, send, HoldOneSite};
use crate::upstream::Upstream;

const NAME: &str = "{{guard:demo}}";
const VALUE: &str = "Synthetic-word-42";

/// A browser whose page has a password field with the focus and sends what was typed. Records every command it gets.
fn page(seen: Arc<Mutex<Vec<Value>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let seen = seen.clone();
            std::thread::spawn(move || serve(stream, &seen));
        }
    });
    address
}

fn serve(mut stream: TcpStream, seen: &Mutex<Vec<Value>>) {
    let Ok(Ok((Request::Upgrade(upgrade), _))) = read_head(&mut stream, parse_request) else {
        return;
    };
    let _ = stream.write_all(&upgrade_response(&upgrade.key));
    let (mut buf, mut site) = (Vec::new(), String::new());
    while let Some(Message::Text(text)) = read_message(&mut stream, &mut buf, Sender::Client) {
        let command: Value = serde_json::from_str(&text).unwrap();
        seen.lock().unwrap().push(command.clone());
        let mut answer = json!({"id": command["id"], "result": {}});
        let event = match command["method"].as_str().unwrap() {
            "Page.navigate" => {
                let url = command["params"]["url"].as_str().unwrap().to_owned();
                site = url.trim_end_matches('/').to_owned();
                Some(
                    json!({"method": "Page.frameNavigated", "params": {"frame": {"id": "F1", "url": url}}}),
                )
            }
            "Runtime.evaluate" => {
                // The page types what the script carries and sends it, as a login form would.
                let script = command["params"]["expression"].as_str().unwrap();
                let (_, carried) = script.rsplit_once("})(").unwrap();
                let carried = format!("[{}]", carried.trim_end_matches(')'));
                let carried: Vec<String> = serde_json::from_str(&carried).unwrap();
                assert_eq!(carried[0], site);
                answer["result"] = json!({"result": {"type": "string", "value": "typed"}});
                Some(
                    json!({"method": "Network.requestWillBeSent", "params": {"request": {"postData": format!("p={}", carried[1])}}}),
                )
            }
            _ => None,
        };
        for message in event.into_iter().chain([answer]) {
            send(&mut stream, &Message::Text(message.to_string()), false);
        }
    }
}

/// Everything the driver reads up to the answer to `command`.
fn exchange(stream: &mut TcpStream, buf: &mut Vec<u8>, command: Value) -> Vec<Value> {
    send(stream, &Message::Text(command.to_string()), true);
    let mut read = Vec::new();
    loop {
        let Some(Message::Text(text)) = read_message(stream, buf, Sender::Server) else {
            panic!("the relay closed the socket");
        };
        read.push(serde_json::from_str::<Value>(&text).unwrap());
        if read[read.len() - 1]["id"] == command["id"] {
            return read;
        }
    }
}

#[test]
fn the_browser_gets_the_value_and_the_driver_never_does() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = format!("http://{}", page(seen.clone()));
    let fills = Arc::new(Fills::default());
    let relay = Relay::bind(RelayConfig {
        upstream: Upstream::parse(&upstream).unwrap(),
        listen_port: 0,
        upstream_header: None,
    })
    .unwrap()
    .filling(fills.clone());
    let listen = relay.local_addr().to_string();
    let endpoint = relay.endpoint();
    let prefix = endpoint.strip_prefix(&format!("http://{listen}")).unwrap();
    let path = format!("{prefix}/devtools/page/P1");
    let decider: Arc<DeciderFactory> = Arc::new(|| Box::new(HoldOneSite));
    std::thread::spawn(move || relay.serve(decider));
    let (mut driver, mut buf) = open(&listen, &path).unwrap();
    let mut go = |id: u64, method: &str, params: Value| {
        exchange(
            &mut driver,
            &mut buf,
            json!({"id": id, "method": method, "params": params}),
        )
    };
    let order = || FillOrder {
        placeholder: NAME.to_owned(),
        site: "https://app.example.com".to_owned(),
        value: Zeroizing::new(VALUE.to_owned()),
        uses: 1,
    };

    go(
        1,
        "Page.navigate",
        json!({"url": "https://other.example.com/"}),
    );
    fills.open("first", vec![order()]);
    let refused = go(2, "Input.insertText", json!({"text": NAME}));
    assert_eq!(refused.len(), 1);
    assert!(refused[0]["error"]["message"]
        .as_str()
        .unwrap()
        .contains("another site"));
    assert_eq!(fills.close("first")[0].times, 0);

    go(
        3,
        "Page.navigate",
        json!({"url": "https://app.example.com/"}),
    );
    fills.open("second", vec![order()]);
    let typed = go(4, "Input.insertText", json!({"text": NAME}));
    assert_eq!(fills.close("second")[0].times, 1);
    // The request event the page sent, without the value, and the answer. Guard's own question
    // to the page is not shown to the driver.
    assert_eq!(
        typed[0]["params"]["request"]["postData"],
        format!("p={NAME}")
    );
    assert_eq!(typed[1..], [json!({"id": 4, "result": {}})]);

    let seen = seen.lock().unwrap();
    let carrying: Vec<&Value> = seen
        .iter()
        .filter(|command| command.to_string().contains(VALUE))
        .map(|command| &command["method"])
        .collect();
    assert_eq!(carrying, ["Runtime.evaluate"]);
    assert!(!seen
        .iter()
        .any(|command| command["method"] == "Input.insertText"));
}
