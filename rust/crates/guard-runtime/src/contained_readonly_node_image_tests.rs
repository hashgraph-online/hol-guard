use super::*;
use std::os::unix::fs::symlink;

const OTHER: &[u8] = b"\0--throw-deprecation\0";

fn image(parts: &[&[u8]]) -> Vec<u8> {
    let mut bytes = b"\x7fELF".to_vec();
    for part in parts {
        bytes.extend(std::iter::repeat_n(b'x', 50));
        bytes.extend_from_slice(part);
    }
    bytes
}

#[test]
fn an_image_that_registers_the_option_offers_it() {
    assert_eq!(search(&image(&[OTHER, WANTED])[..], CHUNK), Some(true));
    assert_eq!(search(&image(&[WANTED, OTHER])[..], CHUNK), Some(true));
}

#[test]
fn an_option_that_follows_another_name_directly_is_found() {
    let table = b"\x7fELF\0--throw-deprecation\0--disable-wasm-trap-handler\0";
    assert_eq!(search(&table[..], CHUNK), Some(true));
}

#[test]
fn an_older_node_image_without_the_option_does_not_offer_it() {
    assert_eq!(search(&image(&[OTHER])[..], CHUNK), Some(false));
}

#[test]
fn an_image_that_only_mentions_the_option_does_not_offer_it() {
    for mention in [
        &b"\0--disable-wasm-trap-handler-for-workers\0"[..],
        b"\0see --disable-wasm-trap-handler\0",
        b"'--disable-wasm-trap-handler',",
    ] {
        assert_eq!(search(&image(&[OTHER, mention])[..], CHUNK), Some(false));
        assert_eq!(search(&image(&[mention])[..], CHUNK), None);
    }
}

#[test]
fn an_option_that_lies_across_two_reads_is_found() {
    for chunk in 1..90 {
        let found = search(&image(&[OTHER, WANTED])[..], chunk);
        assert_eq!(found, Some(true), "reads of {chunk}");
        let older = search(&image(&[OTHER])[..], chunk);
        assert_eq!(older, Some(false), "reads of {chunk}");
    }
}

#[test]
fn only_an_elf_image_holding_nodes_options_answers() {
    let root = tempfile::tempdir().unwrap();
    let node = root.path().join("node");
    std::fs::write(&node, image(&[OTHER, WANTED])).unwrap();
    assert_eq!(offers_wasm_trap_option(&node), Some(true));
    let link = root.path().join("nodejs");
    symlink(&node, &link).unwrap();
    assert_eq!(offers_wasm_trap_option(&link), Some(true));

    // A loader for a shared `libnode`, a script and a folder do not say.
    let loader = root.path().join("loader");
    std::fs::write(&loader, image(&[b"\0libnode.so.127\0"])).unwrap();
    assert_eq!(offers_wasm_trap_option(&loader), None);
    let script = root.path().join("script");
    let mut text = b"#!/bin/sh\n".to_vec();
    text.extend_from_slice(WANTED);
    std::fs::write(&script, text).unwrap();
    assert_eq!(offers_wasm_trap_option(&script), None);
    assert_eq!(offers_wasm_trap_option(root.path()), None);
    assert_eq!(offers_wasm_trap_option(&root.path().join("none")), None);
}
