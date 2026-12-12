use crate::scan_text;
use guard_rules::MAX_SCAN_BYTES;

fn flagged(text: &str) -> bool {
    [false, true].into_iter().any(|local| {
        scan_text(text, local, true, MAX_SCAN_BYTES, None)
            .matches
            .iter()
            .any(|matched| matched.classifier == "credential-assignment")
    })
}

#[test]
fn source_that_names_a_credential_without_holding_one_is_clean() {
    let mut held = Vec::new();
    for line in [
        // A comment that explains the value in a sentence.
        "    // Lease token: which worker holds the lease. Stale workers lose it.\n",
        "// Fencing token: which drain invocation holds the lease.\n",
        "# Refresh token: identifies the session that renewed last.\n",
        " * Session secret: must stay out of every log line.\n",
        "12:  // Lease token: which worker holds the lease.\n",
        // A regular expression that looks for the name itself.
        "    expect(body).not.toMatch(/[^_]token:/);\n",
        "    expect(body).toMatch(/token: /);\n",
        // A ternary whose `:` separates two plain labels.
        "  routeId: isEmail ? 'reset-link-token' : 'invite-link',\n",
        "  kind: isEmail ? 'reset_token' : 'invite',\n",
        "  label: ok ? \"session token\" : \"none\",\n",
        // A test double typed with generics.
        "  refreshSessionAccessToken: vi.fn<() => Promise<string | null>>(),\n",
        "const issueToken = vi.fn<() => string>();\n",
        "  apiKey: jest.fn<(id: string) => Promise<void>>(),\n",
    ] {
        if flagged(line) {
            held.push(line);
        }
    }
    assert!(held.is_empty(), "still flagged: {held:?}");
}

#[test]
fn values_beside_those_shapes_stay_flagged() {
    // Built at run time so secret scanners do not read the source as a key.
    let api_line = format!(
        "// api_token: {}\n",
        ["Kq7x", "P9mN", "2vR8", "sT4w"].concat()
    );
    let mixed_line = format!(
        "  kind: isEmail ? 'reset_token' : '{}',\n",
        ["sk12", "3456", "7890", "abcd"].concat()
    );
    let digit_line = format!(
        "  kind: isEmail ? 'reset_token' : '{}',\n",
        ["Kq7x", "P9mN", "2vR8", "sT4w"].concat()
    );
    let mut missed = Vec::new();
    for line in [
        // A commented-out setting or passphrase is not a sentence.
        "# admin password: correct horse battery staple\n",
        api_line.as_str(),
        "# token: which7Kq9xP2mN4vR8\n",
        // Outside a comment the sentence rule does not apply.
        "password: which horse battery staple\n",
        // A pattern whose value carries letters or digits.
        "const re = (/token: sk_live_51HxQ2mN8vR4tY7w/);\n",
        // A ternary branch that could be a value.
        mixed_line.as_str(),
        digit_line.as_str(),
        "  token: isEmail ? 'Kq7xP9mN2vR8sT4w' : null,\n",
        // A generic call that carries a literal, or a dotenv-style key.
        "  getToken: vi.fn<() => string>(() => \"sk-live-Kq7xP9mN2vR8\"),\n",
        "API_TOKEN: vi.fn<() => string>()\n",
    ] {
        if !flagged(line) {
            missed.push(line);
        }
    }
    assert!(missed.is_empty(), "no longer flagged: {missed:?}");
}

#[test]
fn review_found_bypasses_stay_flagged() {
    let mixed = ["Kq7x", "P9mN", "2vR8", "sT4w"].concat();
    let digits = ["1837", "4659", "2018", "3746"].concat();
    let lower = ["kqxp", "mnrv", "stwz", "abcd"].concat();
    let lines = [
        "// admin password: which horse battery staple".to_owned(),
        format!("# lease token: is my {mixed}"),
        format!("password: serialize<number>({digits})"),
        format!("const token = identity<bigint>({digits}n);"),
        format!("const kind = isEmail ? 'reset_token' : 'label' + '{mixed}';"),
        format!("const kind = ok ? '{mixed}_token' : 'invite';"),
        format!("Is it set? \"api-token\": \"{lower}\""),
        format!("const kind = ok ?'reset-token': '{lower}';"),
        format!("const kind = ok ? 'reset-password' : '{lower}';"),
    ];
    for line in &lines {
        assert!(flagged(line), "stays flagged: {line}");
    }
}

#[test]
fn a_long_line_of_ternary_labels_scans_in_linear_time() {
    let line = "ok ? 'reset-token' : 'invite', ".repeat(8 * 1024);
    let started = std::time::Instant::now();
    let _ = flagged(&line);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "long ternary line took {:?}",
        started.elapsed()
    );
}
