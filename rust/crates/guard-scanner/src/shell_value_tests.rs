use crate::scan_text;
use guard_rules::MAX_SCAN_BYTES;

const SAMPLE: &str = concat!("Kq7xY2mN", "9pL4vR8tW3sZ");

fn flagged(text: &str) -> bool {
    scan_text(text, true, true, MAX_SCAN_BYTES, None)
        .matches
        .iter()
        .any(|matched| matched.classifier == "credential-assignment")
}

#[test]
fn a_value_looked_up_with_quoted_arguments_is_not_a_credential() {
    for line in [
        "git -c credential.helper='!f(){ echo username=x; echo \"password=$(gh auth token)\"; }; f' fetch",
        "git -c credential.helper='!f(){ echo \"password=$(gh auth token -u someone)\"; }; f' fetch",
        "API_KEY=\"$(kubectl -n app get secret app-env -o jsonpath='{.data.API_KEY}' | base64 -d)\"",
        "token=$(\"$cli\" auth token --user example --hostname \"$host\" 2>/dev/null)",
        "SERVICE_TOKEN=\"$(<\"$folder/state/access-token\")\" make check",
        "token=\"$(printf '%s' \"$line\" | tr '?;&' '\\n' | sed -n 's/^code=//p')\"",
        "token=\"$(printf '%-10s' \"$line\" | cut -c1-8)\"",
        "token=\"$(printf '%.8s' \"$line\")\"",
        "token=\"$(printf '%04lx' \"$line\")\"",
        "token=$(cat 'state/access-token')",
        r"token=$(cut -f2 -d$'\t' state/access-token)",
        "token=$(cat '/srv/state/access/token')",
        "token=$(cat './state/access/token')",
        "token=\"${token//%/%25}\"",
        "token=\"${APP_TOKEN:-${CI_TOKEN:-}}\"",
        "token=\"${APP_TOKEN:-${CI_TOKEN}}\"",
        "GH_TOKEN=$token gh api user",
        "GH_TOKEN=$APP_TOKEN \"$cli\" api user",
    ] {
        assert!(!flagged(line), "{line}");
    }
}

#[test]
fn a_value_spelled_inside_a_lookup_is_still_a_credential() {
    for line in [
        format!("TOKEN=\"$(printf '%s' '{SAMPLE}')\""),
        format!("TOKEN=$(printf '%s' \"$x\" '{SAMPLE}')"),
        format!("TOKEN=$(tool '{SAMPLE}')"),
        format!("TOKEN=$(tool -f '{{{SAMPLE}}}')"),
        "PASSWORD=$(tool --phrase 'correct horse battery staple')".to_owned(),
        "PASSWORD=$(tool 'correct/horse/battery/staple')".to_owned(),
        "PASSWORD=\"$(basename 'hunter2')\"".to_owned(),
        "PASSWORD=$(basename $'hunter2')".to_owned(),
        r"PASSWORD=$(basename $'\x68unter2')".to_owned(),
        "PASSWORD=$(basename $\"hunter2\")".to_owned(),
        "PASSWORD=$(cat <<< $'hunter2')".to_owned(),
        "PASSWORD=$(basename 'winter-harbour-29')".to_owned(),
        "PASSWORD=$(printf '%s%s%s' %d%u %s%c)".to_owned(),
        "PASSWORD=$(echo %d%u%s%c)".to_owned(),
        "PASSWORD=$(printf h; printf u; printf n; printf t; printf e; printf r)".to_owned(),
        "PASSWORD=$(printf hu && printf nt; echo er)".to_owned(),
        "PASSWORD=$(echo \"winterharbour\")".to_owned(),
        "PASSWORD=$(printf 'winter-harbour*lantern')".to_owned(),
        "PASSWORD=$(echo \"winter harbour. lantern*\")".to_owned(),
        "PASSWORD=$(cat \"$(printf 'winter-harbour*lantern')\")".to_owned(),
        "PASSWORD=$(printf '%s' \"$x-winter-harbour-lantern\")".to_owned(),
        "PASSWORD=\"$(cat file)\"'winter-harbour-29'".to_owned(),
        "PASSWORD=$(awk 'BEGIN{print \"winterharbour\"}')".to_owned(),
        "PASSWORD=$(printf -- -winter-harbour)".to_owned(),
        "PASSWORD=\"$(printf 'hunter')\"".to_owned(),
        "PASSWORD=\"$(printf '%shunter')\"".to_owned(),
        "PASSWORD=\"$(printf '%-10lunter')\"".to_owned(),
        "PASSWORD=\"$(printf '%123456789s')\"".to_owned(),
        "PASSWORD=$(printf '%s%s' winter harbor)".to_owned(),
        "PASSWORD=$(printf '%s %s %s' blue lamp road)".to_owned(),
        "PASSWORD=\"${NAME/x/abc}\"".to_owned(),
        "PASSWORD=\"${NAME/x/${Y:-winterharbour}}\"".to_owned(),
        "PASSWORD=\"${NAME/x/harbour77}\"".to_owned(),
        format!("echo \"password=$(gh auth token){SAMPLE}\""),
        format!("token=\"${{APP_TOKEN:-{SAMPLE}}}\""),
        "password=\"${APP_PASSWORD:-winterharbour}\"".to_owned(),
        "password=\"${APP_PASSWORD:-${OTHER:-winterharbour}}\"".to_owned(),
        "DB_PASSWORD=$uperSecret99 make".to_owned(),
        "DB_PASSWORD=$winterharbour make".to_owned(),
        format!("GH_TOKEN=$token{SAMPLE} gh api user"),
        "TOKEN=$(tool \"$x\"".to_owned(),
    ] {
        assert!(flagged(&line), "{line}");
    }
}
