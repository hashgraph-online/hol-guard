use super::super::holds_literal_secret;
use super::super::value;
use super::{looks_random, WORDS};

/// Values are assembled from pieces so this file does not itself hold one.
fn joined(parts: &[&str]) -> String {
    parts.concat()
}

#[test]
fn ordinary_words_under_a_field_key_are_not_secrets() {
    for text in [
        "{ key: \"workflow\", label: \"Workflow\" },\n",
        "{ key: 'skills', label: 'Skills' },\n",
        "{ \"key\": \"drafts\", \"count\": 3 }\n",
        "const cacheKey = \"weights\";\n",
        "sortKey: \"width-switch\",\n",
        "sort_key = \"lengths_eighths\"\n",
        "{ key: \"row:rhythm\" },\n",
        "key: Lightweight\n",
    ] {
        assert!(!holds_literal_secret(text), "{text}");
    }
}

#[test]
fn references_in_a_field_key_template_are_not_secrets() {
    for text in [
        "return { key: `length-${length.from}`, label };\n",
        "return { key: `chunk-${chunk.from}`, label };\n",
        "key: `cohort-${cohort.from}`,\n",
        "key: `${batch.kind}-${batch?.shift.start}`,\n",
        "const queryKey = `synth:${synth.width}`;\n",
    ] {
        assert!(!holds_literal_secret(text), "{text}");
    }
}

#[test]
fn a_generated_value_under_a_field_key_is_still_a_secret() {
    let mixed = joined(&["q7Zv", "T2kM", "bR9x", "Lw4c"]);
    let lower = joined(&["qzvt", "kmbr", "wplh", "snxj"]);
    for value in [
        mixed.clone(),
        lower.clone(),
        format!("length-{mixed}"),
        format!("{mixed}-workflow"),
        format!("skills-{lower}-drafts"),
        format!("{mixed}-${{length.from}}"),
        format!("workflow{lower}"),
        format!("item-${{{lower}}}"),
        format!("item-${{keys.{lower}}}"),
    ] {
        for text in [
            format!("{{ key: `{value}` }}\n"),
            format!("cacheKey = `{value}`\n"),
        ] {
            assert!(holds_literal_secret(&text), "{text}");
        }
    }
}

/// A word taken away leaves its separator, which must not make what stays
/// read as a path, a member or a name.
#[test]
fn a_generated_value_joined_to_a_word_is_still_a_secret() {
    let mixed = joined(&["q7Zv", "T2kM", "bR9x", "Lw4c"]);
    for joint in [".", "/", "_", "-", ":", "@", "#", " "] {
        for value in [
            format!("workflow{joint}{mixed}"),
            format!("{mixed}{joint}workflow"),
            format!("workflow{joint}{mixed}{joint}drafts"),
            format!("${{row.kind}}{joint}{mixed}"),
        ] {
            assert_eq!(
                looks_random("key", &value),
                value::looks_random(&value),
                "{value}"
            );
        }
    }
    for joint in [".", "-"] {
        let value = format!("workflow{joint}{mixed}");
        assert!(
            holds_literal_secret(&format!("{{ key: \"{value}\" }}\n")),
            "{value}"
        );
    }
}

/// The part next to a reference is judged as it would be on its own.
#[test]
fn a_reference_hides_nothing_beside_it() {
    let mixed = joined(&["q7Zv", "T2kM", "bR9x", "Lw4c"]);
    for value in [
        format!("{mixed}-${{row.id}}"),
        format!("skills-{mixed}-${{row.id}}"),
    ] {
        assert!(looks_random("key", &value), "{value}");
    }
}

/// Only a field's own key reads words this way. A name that may hold a
/// credential keeps the whole value, listed words included.
#[test]
fn a_credential_name_keeps_the_whole_value() {
    for name in [
        "password",
        "token",
        "secret",
        "apiKey",
        "api_key",
        "secretKey",
        "accessKey",
        "privateKey",
        "authKey",
        "signingKey",
        "encryptionKey",
        "licenseKey",
        "masterKey",
        "sharedKey",
        "tokenCacheKey",
        "keyring",
    ] {
        for value in ["lengths", "chunk-${chunk.from}"] {
            assert_eq!(
                looks_random(name, value),
                value::looks_random(value),
                "{name} {value}"
            );
        }
        assert!(looks_random(name, "lengths"), "{name}");
    }
}

/// The list is searched in order, and a word the letter screens already read
/// as a word has no place in it.
#[test]
fn the_list_is_sorted_and_holds_only_misread_words() {
    assert!(WORDS.windows(2).all(|pair| pair[0] < pair[1]));
    for word in WORDS {
        assert!(value::looks_random(word), "{word}");
        assert!(!looks_random("key", word), "{word}");
    }
}
