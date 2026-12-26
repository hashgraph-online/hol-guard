use guard_contracts::{BrowserSensitiveSurfaceV1, BrowserStepKindV1, BrowserVerbV1};

use super::*;
use crate::browser_card::{headline, verb_phrase};

/// Every verb. The match below fails to build when a verb is added, so the lint covers it.
pub(super) fn all_verbs() -> Vec<BrowserVerbV1> {
    use BrowserVerbV1::*;
    let verbs = vec![
        Navigate,
        Read,
        Click,
        Type,
        Key,
        Select,
        Scroll,
        Screenshot,
        Upload,
        Download,
        Evaluate,
        CookieRead,
        CookieWrite,
        StorageRead,
        StorageWrite,
        Intercept,
        Permission,
        TabControl,
        Attach,
        ExtensionManage,
        ProfileManage,
        AuthenticatorManage,
        AppInstall,
        Record,
        Emulate,
        Delegate,
        DelegateRead,
        Other,
    ];
    for verb in &verbs {
        match verb {
            Navigate | Read | Click | Type | Key | Select | Scroll | Screenshot | Upload
            | Download | Evaluate | CookieRead | CookieWrite | StorageRead | StorageWrite
            | Intercept | Permission | TabControl | Attach | ExtensionManage | ProfileManage
            | AuthenticatorManage | AppInstall | Record | Emulate | Delegate | DelegateRead
            | Other => {}
        }
    }
    verbs
}

fn all_steps() -> Vec<Option<BrowserStepKindV1>> {
    use BrowserStepKindV1::*;
    let steps = [
        Pay,
        Delete,
        Send,
        SignIn,
        GrantAccess,
        SecuritySetting,
        Install,
    ];
    for step in &steps {
        match step {
            Pay | Delete | Send | SignIn | GrantAccess | SecuritySetting | Install => {}
        }
    }
    std::iter::once(None)
        .chain(steps.into_iter().map(Some))
        .collect()
}

#[test]
fn every_card_variant_passes_the_text_lint() {
    let chip_sets: [&[BrowserSensitiveSurfaceV1]; 2] =
        [&[], &[BrowserSensitiveSurfaceV1::PasswordField]];
    let mut checked = 0;
    for agent in ["Claude Code", "Codex", "The agent"] {
        for verb in all_verbs() {
            for step in all_steps() {
                for chips in chip_sets {
                    for site in [Some("app.example.test"), None] {
                        let title = headline(agent, verb, verb_phrase(verb), site);
                        let line = if_you_allow(verb, step, None, chips, site, verb_phrase(verb));
                        let label = always_allow_label(verb, step, None, chips, site);
                        let problems = card_text_problems(&title, &line, &label);
                        assert!(problems.is_empty(), "{problems:?}");
                        checked += 1;
                    }
                }
            }
        }
    }
    assert_eq!(checked, 3 * all_verbs().len() * 8 * 2 * 2);
}

#[test]
fn the_lint_catches_each_rule() {
    let line = "If you allow: the browser opens this page. Guard still checks each later step.";
    let label = "Always allow opening pages on app.example.test";
    let long = "Claude Code wants to do one two three four five six seven eight";
    assert_eq!(card_text_problems(long, line, label).len(), 1);
    assert_eq!(
        card_text_problems("Codex wants to open a page", "", label).len(),
        1
    );
    assert_eq!(
        card_text_problems("Codex wants to open a page", line, "Always allow").len(),
        1
    );
    let jargon = card_text_problems("Codex wants to change the MCP profiles", line, label);
    assert_eq!(jargon.len(), 2, "{jargon:?}");
}

#[test]
fn the_examples_in_the_prd_read_as_written() {
    use BrowserVerbV1::*;
    let site = Some("app.example.test");
    assert_eq!(
        always_allow_label(Click, Some(BrowserStepKindV1::Delete), None, &[], site),
        "Always allow delete steps on app.example.test"
    );
    assert_eq!(
        if_you_allow(
            Click,
            Some(BrowserStepKindV1::Delete),
            None,
            &[],
            site,
            verb_phrase(Click)
        ),
        "If you allow: this one delete step happens. Other delete steps will ask again."
    );
    let password = [BrowserSensitiveSurfaceV1::PasswordField];
    assert_eq!(
        always_allow_label(Type, None, None, &password, Some("login.example.test")),
        "Always allow passwords on login.example.test"
    );
    assert_eq!(
        if_you_allow(Type, None, None, &password, Some("login.example.test"), verb_phrase(Type)),
        "If you allow: the password is sent to login.example.test. Guard still checks each later step."
    );
    assert_eq!(
        always_allow_label(Navigate, None, None, &[], None),
        "Always allow this step"
    );
}

#[test]
fn a_header_read_is_named_in_the_headline_and_the_saved_answer() {
    let site = Some("app.example.test");
    let headers = [BrowserSensitiveSurfaceV1::AuthHeaders];
    let verb = BrowserVerbV1::CookieRead;
    let phrase = "read cookies or sign-in headers";
    for place in [site, None] {
        let title = headline("Claude Code", verb, phrase, place);
        let line = if_you_allow(verb, None, None, &headers, place, phrase);
        let label = always_allow_label(verb, None, None, &headers, place);
        assert!(title.contains(phrase) && line.contains(phrase));
        let problems = card_text_problems(&title, &line, &label);
        assert!(problems.is_empty(), "{problems:?}");
    }
    assert_eq!(
        always_allow_label(verb, None, None, &headers, site),
        "Always allow reading cookies and sign-in headers on app.example.test"
    );
}

#[test]
fn each_secret_kind_names_itself_and_the_site() {
    use BrowserSecretKindV1::*;
    let site = Some("shop.example.test");
    let rows = [
        (Password, "type a password", "passwords"),
        (OneTimeCode, "type a one-time code", "one-time codes"),
        (Payment, "type payment details", "payment details"),
        (SignInDetails, "use sign-in details", "sign-in details"),
    ];
    for (kind, phrase, noun) in rows {
        for verb in [BrowserVerbV1::Type, BrowserVerbV1::Navigate] {
            assert_eq!(secret_phrase(kind), phrase);
            let title = headline("Claude Code", verb, phrase, site);
            assert_eq!(
                title,
                format!("Claude Code wants to {phrase} on shop.example.test")
            );
            let line = if_you_allow(verb, None, Some(kind), &[], site, phrase);
            assert!(line.contains("sent to shop.example.test."), "{line}");
            let label = always_allow_label(verb, None, Some(kind), &[], site);
            assert_eq!(label, format!("Always allow {noun} on shop.example.test"));
            assert_eq!(
                card_text_problems(&title, &line, &label),
                Vec::<String>::new()
            );
        }
    }
}
