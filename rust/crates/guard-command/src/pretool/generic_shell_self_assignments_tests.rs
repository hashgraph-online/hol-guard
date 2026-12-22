use super::super::segments;
use super::*;

fn readings(command: &str) -> Result<Vec<String>, TooLarge> {
    let readings =
        with_assignments_expanded(command, &segments(command)).map(|readings| readings.texts);
    if let Ok(texts) = &readings {
        let written: usize = texts.iter().map(String::len).sum();
        assert!(written <= command.len() + EXPANSION_BUDGET, "{command}");
    }
    readings
}

/// The reading that starts from the first value of every name, or `command` if none differs.
fn expand(command: &str) -> Result<String, TooLarge> {
    let first = readings(command)?.into_iter().next();
    Ok(first.unwrap_or_else(|| command.to_owned()))
}

#[test]
fn values_built_from_other_values_are_followed() {
    for (command, tail) in [
        ("A=one; B=\"$A-two\"; echo ${B}", "echo one-two"),
        ("AB=long; A=short; echo $AB $A", "echo long short"),
        ("A=one; echo $AX ${A:-x} \\$ $1", "echo $AX ${A:-x} \\$ $1"),
    ] {
        let expanded = expand(command).unwrap();
        assert!(expanded.ends_with(tail), "{command}: {expanded}");
    }
}

#[test]
fn a_value_that_names_itself_is_entered_once() {
    let expanded = expand("P='$P:$P:/opt/bin'; echo $P").unwrap();
    assert!(expanded.ends_with("echo $P:$P:/opt/bin"), "{expanded}");
    // The next value of the same name is what a reference inside the first one reads.
    let expanded = expand("P='${P}/x'; P=root; echo $P").unwrap();
    assert!(expanded.ends_with("echo root/x"), "{expanded}");
}

#[test]
fn self_and_mutually_referencing_values_stay_small() {
    let body = "for x in 1 2; do printf %s \"$x\"; done; ";
    let own = format!("S='{}{}'; echo \"$S\"", body, "$S ".repeat(13));
    let mutual = "A='$B $C $A'; B='$A $C $B'; C='$A $B $C'; echo $A $B $C";
    for command in [own.as_str(), mutual] {
        let expanded = expand(command).unwrap();
        assert!(expanded.len() < 64 * command.len(), "{}", expanded.len());
    }
}

#[test]
fn growth_past_the_budget_is_reported() {
    // Each value doubles the one before it, and no value names itself.
    let mut doubling = "V0=xxxxxxxx; ".to_owned();
    for step in 1..40 {
        doubling.push_str(&format!("V{step}=\"$V{0}$V{0}\"; ", step - 1));
    }
    doubling.push_str("echo $V39");
    assert_eq!(expand(&doubling), Err(TooLarge));
    // The same with nothing to write still costs a step for every reference.
    assert_eq!(expand(&doubling.replace("xxxxxxxx", "")), Err(TooLarge));
    // One pass over one large value is enough.
    let wide = format!("V={}; echo {}", "x".repeat(4_000), "$V ".repeat(4_000));
    assert_eq!(expand(&wide), Err(TooLarge));
    // A chain of values is followed only so far.
    let mut chain = "V0=x; ".to_owned();
    for step in 1..=MAX_CHAIN + 1 {
        chain.push_str(&format!("V{step}=$V{}; ", step - 1));
    }
    chain.push_str(&format!("echo $V{}", MAX_CHAIN + 1));
    assert_eq!(expand(&chain), Err(TooLarge));
}

#[test]
fn many_plain_assignments_are_expanded() {
    let mut command = String::new();
    for step in 0..1_500 {
        command.push_str(&format!("V{step}=value{step}; "));
    }
    command.push_str("echo $V1499");
    assert!(expand(&command).unwrap().ends_with("echo value1499"));
}

#[test]
fn every_value_of_a_name_is_read() {
    let texts = readings("A=one; B='$A-b'; A=two; A=two; eval \"echo $B\"").unwrap();
    assert_eq!(texts.len(), 2);
    assert!(texts[0].contains("echo one-b") && texts[1].contains("echo two-b"));
    assert_eq!(readings("echo $A"), Ok(Vec::new()));
    let values = |count: usize| {
        let assigned: String = (0..count).map(|value| format!("A={value}; ")).collect();
        readings(&format!("{assigned}open $A"))
    };
    assert_eq!(values(MAX_READINGS).unwrap().len(), MAX_READINGS);
    assert_eq!(values(MAX_READINGS + 1), Err(TooLarge));
    let counter: String = (0..200).map(|value| format!("A={value}; ")).collect();
    assert_eq!(readings(&format!("{counter}echo $A")), Ok(Vec::new()));
}

#[test]
fn a_command_is_read_with_every_mix_of_the_values_it_uses() {
    let mixes = |command: &str| {
        with_assignments_expanded(command, &segments(command)).map(|readings| {
            let mut commands: Vec<String> = readings
                .commands
                .iter()
                .map(|words| words.join(" "))
                .filter(|text| text.starts_with("echo"))
                .collect();
            commands.sort();
            commands
        })
    };
    let command = "A=one; A=two; B='$C'; C=x; C=y; D=1; D=2; echo http:$A-$B; open x";
    assert_eq!(
        mixes(command).unwrap(),
        [
            "echo http:one-x",
            "echo http:one-y",
            "echo http:two-x",
            "echo http:two-y"
        ]
    );
    // One reassigned name is already covered by the readings of the whole text.
    assert_eq!(
        mixes("A=one; A=two; B=x; echo http:$A-$B; open x"),
        Ok(Vec::new())
    );
    let names = |label: &str, tail: &str, count: usize| {
        let assigned: String = (0..count)
            .map(|name| format!("N{name}=a; N{name}=b; "))
            .collect();
        let used: String = (0..count).map(|name| format!("$N{name} ")).collect();
        mixes(&format!("{assigned}echo {label} {used}{tail}"))
    };
    assert_eq!(names("http:", "; open x", 8).unwrap().len(), MAX_MIXES);
    assert_eq!(names("http:", "; open x", 9), Err(TooLarge));
    // The program may itself come from a variable.
    assert_eq!(names("http:", "; $RUN x", 9), Err(TooLarge));
    assert_eq!(
        names("http:", "; if true; then $RUN x; fi", 9),
        Err(TooLarge)
    );
    assert_eq!(names("'\\x68'", "; open x", 9), Err(TooLarge));
    // Too many mixes say nothing when no address can be spelled, or nothing could open it.
    assert_eq!(names("sum:", "; open x", 9), Ok(Vec::new()));
    assert_eq!(names("http:", "", 9), Ok(Vec::new()));
}

#[test]
fn a_private_use_character_of_the_command_is_kept() {
    let expanded = expand("P='$P'; echo $P \u{e000}").unwrap();
    assert!(expanded.ends_with("echo $P \u{e000}"), "{expanded}");
}
