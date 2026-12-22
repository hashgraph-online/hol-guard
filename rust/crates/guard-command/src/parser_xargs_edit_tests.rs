use super::xargs_sed_edit;

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn xargs_running_only_sed_scripts_over_its_input_is_modelled() {
    for (arguments, sed) in [
        ("sed -i s/old/new/g", "sed -i s/old/new/g"),
        ("-r sed -i s/old/new/g", "sed -i s/old/new/g"),
        ("-0 sed -i -e s/old/new/g", "sed -i -e s/old/new/g"),
        ("--null --no-run-if-empty gsed -i s/a/b/", "gsed -i s/a/b/"),
        ("-n 20 -P4 sed -i.bak s/a/b/", "sed -i.bak s/a/b/"),
        ("-t sed -E -i s/a+/b/", "sed -E -i s/a+/b/"),
    ] {
        let arguments = words(arguments);
        assert_eq!(
            xargs_sed_edit(Some("xargs"), &arguments),
            Some(&words(sed)[..]),
            "{arguments:?}"
        );
    }
    assert!(xargs_sed_edit(Some("/usr/bin/xargs"), &words("sed -i s/a/b/")).is_some());
}

#[test]
fn every_other_xargs_program_or_option_keeps_the_refusal() {
    for arguments in [
        // Another program, or `sed` behind one.
        "perl -pi -e s/a/b/",
        "sh -c sed",
        "env sed -i s/a/b/",
        "/bin/sed -i s/a/b/",
        // A placeholder, argument file, prompt or delimiter.
        "-I {} sed -i s/a/b/ {}",
        "-I{} sed -i s/a/b/ {}",
        "-a list.txt sed -i s/a/b/",
        "-p sed -i s/a/b/",
        "-d , sed -i s/a/b/",
        // A count that is not a number.
        "-n x sed -i s/a/b/",
        "-n",
        // A file operand beside the input, or a script the input could become.
        "sed -i s/a/b/ README.md",
        "sed -i -e s/a/b/ README.md",
        "sed -i",
        "sed -i -f edits.sed",
        "sed -i --file=edits.sed",
        "sed -i s/a/b/ ;",
        "sed -i s/a/b/ +",
        "",
    ] {
        assert!(
            xargs_sed_edit(Some("xargs"), &words(arguments)).is_none(),
            "{arguments:?}"
        );
    }
    assert!(xargs_sed_edit(Some("parallel"), &words("sed -i s/a/b/")).is_none());
    assert!(xargs_sed_edit(None, &words("sed -i s/a/b/")).is_none());
}
