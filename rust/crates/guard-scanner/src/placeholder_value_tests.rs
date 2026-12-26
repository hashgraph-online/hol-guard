use crate::scan_text;
use guard_rules::MAX_SCAN_BYTES;

/// Classifiers found in command output (`local == false`) or in a source
/// file read from the workspace (`local == true`).
fn found(text: &str, local: bool) -> Vec<&'static str> {
    scan_text(text, local, true, MAX_SCAN_BYTES, None)
        .matches
        .iter()
        .map(|matched| matched.classifier)
        .filter(|classifier| matches!(*classifier, "credential-assignment" | "npm-auth-token"))
        .collect()
}

/// A value with mixed case and digits, built at run time.
fn live_value() -> String {
    ["Kq7v", "R2mX", "9pL4", "wT8z", "Q1sB", "6nYd"].concat()
}

#[test]
fn a_placeholder_named_withheld_or_sentinel_is_not_a_credential() {
    for line in [
        "    fs::write(dir.join(\".env\"), \"TOKEN=withheld-sentinel\").unwrap();\n",
        "API_KEY=sentinel\n",
        "    password: withheld\n",
    ] {
        assert!(found(line, false).is_empty(), "{line}");
    }
    for line in [
        format!("TOKEN=withheld-{}\n", live_value()),
        format!("API_KEY=sentinel{}\n", live_value()),
        format!("    let line = \"TOKEN=withheld-\"{};\n", live_value()),
        format!(
            "    let line = \"TOKEN=withheld-\" + \"{}\";\n",
            live_value()
        ),
        // A value shorter than the sample length rule still counts once it
        // is joined after the placeholder word.
        format!("TOKEN=withheld-{}\n", &live_value()[..12]),
        format!(
            "    let line = \"TOKEN=withheld-\" + \"{}\";\n",
            &live_value()[..12]
        ),
    ] {
        assert!(!found(&line, false).is_empty(), "{line}");
    }
}

#[test]
fn a_setting_in_a_code_span_ends_where_the_span_closes() {
    for line in [
        "    // `NPM_TOKEN: ${{ secrets.NPM_TOKEN }}` in a publish workflow names where it comes from.\n",
        "    /// `TOKEN: ${{ secrets.TOKEN }}`, then the job reads it.\n",
        "Set ``API_TOKEN=${API_TOKEN}`` in the job environment.\n",
    ] {
        assert!(found(line, false).is_empty(), "{line}");
        assert!(found(line, true).is_empty(), "{line}");
    }
    let value = live_value();
    for line in [
        format!("Set `NPM_TOKEN: {value}` in the workflow.\n"),
        format!("Set `API_TOKEN={value}` in the job environment.\n"),
        format!("Set `API_TOKEN=` to `{value}` in the job environment.\n"),
        format!("Set ``//registry.example.test/:_authToken=${{NPM}}``{value} here.\n"),
        format!("`NPM_TOKEN: ${{{{ secrets.NPM_TOKEN }}}}`{value} glued.\n"),
        format!("    const t = `TOKEN=withheld-` + \"{value}\";\n"),
        format!("    const t = `TOKEN=withheld-` .. \"{value}\";\n"),
        format!("Set `API_TOKEN=sentinel-` + `{value}` here.\n"),
    ] {
        assert!(!found(&line, false).is_empty(), "{line}");
    }
}

#[test]
fn a_prose_answer_in_a_code_span_is_not_a_credential() {
    for line in [
        "/// A reply such as `Token: No.` answers a question.\n",
        "/// A reply such as `Password: No.`, then the next field.\n",
    ] {
        assert!(found(line, false).is_empty(), "{line}");
        assert!(found(line, true).is_empty(), "{line}");
    }
    let line = format!(
        "/// A reply such as `Token: {}.` answers it.\n",
        live_value()
    );
    assert!(!found(&line, false).is_empty(), "{line}");
}

#[test]
fn a_credential_label_mapped_to_a_sentence_is_not_a_credential() {
    for line in [
        "        \"npm registry credentials\" => \"Guard treats .npmrc as sensitive because it may contain registry tokens.\",\n",
        "        \"Python package credentials\" => \"Guard treats .pypirc as sensitive because it may contain package credentials.\",\n",
        "        \"netrc credentials\" => \"Guard treats .netrc as sensitive because it may contain login secrets.\",\n",
        "  \"Reset your password\": \"Click the link we sent to reset your password.\",\n",
    ] {
        assert!(found(line, false).is_empty(), "{line}");
        assert!(found(line, true).is_empty(), "{line}");
    }
    let value = live_value();
    for line in [
        format!("        \"npm registry credentials\" => \"{value}\",\n"),
        format!("        \"password\" => \"{value}\",\n"),
        format!("        password => {value},\n"),
        format!("        :api_token => '{value}',\n"),
        "        \"database password\" => \"Correct9 horse battery staple held tight.\",\n"
            .to_string(),
    ] {
        assert!(!found(&line, true).is_empty(), "{line}");
    }
}

#[test]
fn a_labelled_sentence_keeps_the_match_when_it_is_not_an_explanation() {
    let value = live_value();
    for line in [
        // A value joined after the sentence.
        format!("  \"Reset your password\": \"Click the link we sent to reset your password.\" + \"{value}\",\n"),
        // A credential word only inside a longer word.
        "        \"wifi password\" => \"Seven purple monkeys dance because rain may fall.\",\n".to_string(),
        // A plain statement that explains nothing.
        "        \"database password\" => \"Purple elephants dance under the quiet password moon.\",\n".to_string(),
    ] {
        assert!(!found(&line, false).is_empty(), "{line}");
        assert!(!found(&line, true).is_empty(), "{line}");
    }
}

#[test]
fn an_arrow_wrapped_onto_the_next_line_keeps_the_match() {
    let text = format!(
        "$config = [\n    'password' =>\n        '{}',\n];\n",
        live_value()
    );
    assert!(!found(&text, true).is_empty(), "{text}");
}

#[test]
fn many_arms_or_spans_on_one_line_are_judged_once_each() {
    let arms = "\"password\" => \"password\", ".repeat(64);
    let spans = "`API_TOKEN=sentinel` ".repeat(64);
    for line in [arms, spans] {
        let started = std::time::Instant::now();
        let _ = found(&line, false);
        let _ = found(&line, true);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{} took {:?}",
            &line[..24],
            started.elapsed()
        );
    }
}

#[test]
fn a_line_past_the_cut_bound_keeps_its_live_values() {
    // Past the bound a code span is not cut and an arm is not judged, so the
    // value stays a finding rather than being read as a placeholder.
    let filler = "word ".repeat(1000);
    let value = live_value();
    for line in [
        format!("{filler}Set `API_TOKEN={value}` in the shell.\n"),
        format!("{filler}\"database password\" => \"{value}\",\n"),
    ] {
        assert!(
            !found(&line, false).is_empty(),
            "{}",
            &line[line.len() - 48..]
        );
    }
}

#[test]
fn a_short_line_still_gets_its_span_cut() {
    // The bound applies only past the line length it names.
    let line = format!(
        "Set `TOKEN=${{{{ secrets.TOKEN }}}}` in the publish workflow{}\n",
        " ".repeat(64)
    );
    assert!(found(&line, false).is_empty(), "{line}");
}

#[test]
fn a_labelled_sentence_past_the_line_bound_keeps_its_match() {
    // The sentence check walks back only a bounded part of its line, so a
    // label far into one long line is not excused and many of them stay cheap.
    let arm = "\"npm registry credentials\" => \"Guard treats .npmrc as sensitive because it may contain registry tokens.\", ";
    let line = format!("{}{arm}\n", "word ".repeat(1000));
    assert!(!found(&line, true).is_empty());
    let many = arm.repeat(512);
    let started = std::time::Instant::now();
    let _ = found(&many, true);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

/// A Markdown plan longer than the cut bound, written as one JSON string the
/// way a tool result echoes a file, with `item` as one of its checklist lines.
fn plan_as_json(item: &str) -> String {
    let mut lines = vec![
        "# Release lane plan".to_owned(),
        String::new(),
        "## Checklist".to_owned(),
        "- [ ] Check that `PYPI_TOKEN: ${{ secrets.PYPI_TOKEN }}` in the publish workflow still names the repository setting.".to_owned(),
    ];
    for step in 1..=40 {
        lines.push(format!(
            "- [ ] Step {step}: run the lane for batch {step}, copy the summary into the board, and note any case that needs a second run."
        ));
        if step == 20 {
            lines.push(item.to_owned());
        }
    }
    let content = lines.join("\\n");
    assert!(content.len() > 4096);
    format!("{{\"type\":\"create\",\"filePath\":\"docs/plan.md\",\"content\":\"{content}\\n\"}}")
}

#[test]
fn a_document_written_as_one_json_string_is_cut_on_its_own_lines() {
    for item in [
        "- [ ] The setup wizard prints `Password: none.` on a fresh machine; record the screen.",
        "- [ ] Set `TOKEN: ${{ secrets.TOKEN }}`, then the job reads it.",
        "- [ ] Confirm `API_TOKEN=` stays empty in the sample settings file.",
    ] {
        let text = plan_as_json(item);
        assert!(found(&text, false).is_empty(), "{item}");
        assert!(found(&text, true).is_empty(), "{item}");
    }
}

#[test]
fn a_document_written_as_one_json_string_keeps_its_live_values() {
    let value = live_value();
    for item in [
        format!("- [ ] Set `API_TOKEN={value}` in the shell."),
        format!("- [ ] Set `NPM_TOKEN: {value}` in the workflow."),
        // A document line longer than the bound keeps its plain judgment.
        format!(
            "- [ ] {}Set `API_TOKEN=${{{{ secrets.API_TOKEN }}}}` in the shell.",
            "word ".repeat(1000)
        ),
    ] {
        let text = plan_as_json(&item);
        assert!(
            !found(&text, false).is_empty(),
            "{}",
            &item[item.len() - 40..]
        );
    }
}

#[test]
fn a_value_joined_past_the_line_of_its_span_keeps_the_match() {
    let value = live_value();
    for text in [
        format!("const line = `API_TOKEN=sentinel-` \n  + '{value}';\n"),
        plan_as_json(&format!(
            "- [ ] Set `API_TOKEN=sentinel-` \\n  + '{value}';"
        )),
    ] {
        assert!(!found(&text, false).is_empty(), "{}", &text[..20]);
    }
}

#[test]
fn a_table_cell_after_a_code_span_keeps_the_cut() {
    // A table pipe or a quoted word later on the line is not part of the
    // value; only an operator that opens the next line continues it.
    for row in [
        "| `TOKEN=${{ secrets.TOKEN }}` | Publish workflow |",
        "| `TOKEN: ${{ secrets.TOKEN }}` | 'publish' job | \"release\" lane |",
        "`TOKEN=${{ secrets.TOKEN }}` | Publish workflow |",
        "Set `TOKEN=${{ secrets.TOKEN }}` \"in\" the publish workflow",
    ] {
        let line = format!("{row}\n");
        assert!(found(&line, false).is_empty(), "{row}");
        let text = plan_as_json(row);
        assert!(found(&text, false).is_empty(), "{row}");
        assert!(found(&text, true).is_empty(), "{row}");
    }
}

#[test]
fn a_live_value_joined_after_a_code_span_keeps_the_match() {
    let live = live_value();
    for row in [
        format!("Set `TOKEN={live}` | Publish workflow |"),
        format!("| `TOKEN={live}` | 'publish' job |"),
    ] {
        assert!(!found(&format!("{row}\n"), false).is_empty(), "{row}");
    }
}
