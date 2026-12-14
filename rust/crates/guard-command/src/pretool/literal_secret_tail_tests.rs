use super::{holds_tail_secret, tail_secret};

/// Values are assembled from pieces so this file does not itself hold one.
fn joined(parts: &[&str]) -> String {
    parts.concat()
}

fn hex_run() -> String {
    joined(&["9f3a7c1e", "52b8d04f", "6e2a91c7", "3d58b0e4"])
}

#[test]
fn a_basic_authorization_header_with_a_mixed_value_is_a_secret() {
    let text = format!(
        "headers = {{\"Authorization\": \"Basic {}\"}}\n",
        joined(&["Zq7vT2", "kMbR9x", "Lp4W"])
    );
    assert_eq!(tail_secret(&text), Some("basic_header"));
}

#[test]
fn a_query_credential_with_a_mixed_value_is_a_secret() {
    let text = format!(
        "curl \"https://api.example.test/v1/items?user_credentials={}&page=2\"\n",
        joined(&["Zq7vT2kM", "bR9xLp4W", "s8Hd"])
    );
    assert_eq!(tail_secret(&text), Some("query_credential"));
}

#[test]
fn a_query_credential_in_a_python_request_is_a_secret() {
    let text = format!(
        "response = requests.get(\"https://api.example.test/v1/items?user_credentials={}&page=2\")\n",
        joined(&["Zq7vT2kM", "bR9xLp4W", "s8Hd"])
    );
    assert_eq!(tail_secret(&text), Some("query_credential"));
}

#[test]
fn a_secret_name_assigned_a_wrapped_hex_literal_is_a_secret() {
    for text in [
        format!("val secret = decodeHex(\"{}\")\n", hex_run()),
        format!("String tokenValue = Hex.decode(\"{}\");\n", hex_run()),
        format!("password := mustHex(\"{}\")\n", hex_run()),
    ] {
        assert_eq!(tail_secret(&text), Some("wrapped_hex"), "{text}");
    }
}

#[test]
fn a_secret_key_byte_array_is_a_secret() {
    let text = "var secretKey = []byte{0x3a, 0x9f, 0x1c, 0x7e, 0x52, 0xb8, \
                0xd0, 0x4f, 0x6e, 0x2a, 0x91, 0xc7, 0x3d, 0x58, 0xb0, 0xe4}\n";
    assert_eq!(tail_secret(text), Some("byte_array"));
}

#[test]
fn an_environment_key_of_binary_base64_is_a_secret() {
    let text = format!(
        "export SIGNING_KEY={}\n",
        joined(&["n3q/Zv9T", "+k2MbR8x", "Lp4W7c1E", "0aG5uY6s", "Q9fD3hJ2", "xY=="])
    );
    assert_eq!(tail_secret(&text), Some("env_base64"));
}

#[test]
fn sample_keys_and_ordinary_values_stay_ordinary_text() {
    for text in [
        // Published test vectors and docs name sample keys `key` or `privateKey`.
        format!("const privateKey = hexToBytes(\"{}\");\n", hex_run()),
        format!("let key = Buffer.from(\"{}\", \"hex\");\n", hex_run()),
        // A metadata name is not the secret itself.
        format!("secret_hash = sha256(\"{}\")\n", hex_run()),
        // Few distinct bytes is a fill pattern, not key material.
        "var secretKey = []byte{0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, \
         0x00, 0x01, 0x00, 0x01, 0x00, 0x01}\n"
            .to_owned(),
        // A C test-vector array declares its size and is published sample data.
        "static const uint8_t aes_key[] = {0x3a, 0x9f, 0x1c, 0x7e, 0x52, 0xb8, 0xd0, 0x4f, \
         0x6e, 0x2a, 0x91, 0xc7, 0x3d, 0x58, 0xb0, 0xe4};\n"
            .to_owned(),
        // Basic with a single-case value and a placeholder.
        "headers = {\"Authorization\": \"Basic dXNlcjpwYXNz\"}\n".to_owned(),
        "headers = {\"Authorization\": \"Basic YOUR_BASE64_CREDENTIALS\"}\n".to_owned(),
        // A query credential that is a reference or a word.
        "https://api.example.test/v1/items?access_token=${ACCESS_TOKEN}\n".to_owned(),
        "https://api.example.test/v1/items?api_key=replace_with_your_key\n".to_owned(),
        // Base64 of ordinary text, and public keys.
        joined(&["GREETING_TOKEN=", "aGVsbG8gd29y", "bGQgZnJvbSBndWFyZA==\n"]),
        format!(
            "NEXT_PUBLIC_SITE_KEY={}\n",
            joined(&["n3q/Zv9T", "+k2MbR8x", "Lp4W7c1E", "0aG5uY6s", "Q9fD3hJ2", "xY=="])
        ),
    ] {
        assert!(!holds_tail_secret(&text), "{text}");
    }
}
