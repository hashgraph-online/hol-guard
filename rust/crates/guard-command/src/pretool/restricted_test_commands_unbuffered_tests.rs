//! `-u` only stops Python buffering its own output, so it may stand among the
//! isolation flags in front of a contained Python run, once. These checks read
//! the flag parser directly, so they hold on every platform, including Windows,
//! where the pre-tool answer for a POSIX test path is not the contained one.
use super::{python_after_isolation_flags, python_inline_eval_args};

fn rest(words: &[&str]) -> Option<Vec<String>> {
    let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
    python_after_isolation_flags(&words).map(<[String]>::to_vec)
}

#[test]
fn unbuffered_output_stands_among_the_isolation_flags() {
    for flags in [
        &["-u"][..],
        &["-I", "-u"],
        &["-u", "-I", "-S"],
        &["-u", "-IS"],
    ] {
        let mut words = flags.to_vec();
        words.extend(["-c", "print(1)"]);
        assert_eq!(
            rest(&words),
            Some(vec!["-c".to_owned(), "print(1)".to_owned()]),
            "{words:?}"
        );
    }
}

#[test]
fn unbuffered_output_counts_once() {
    assert_eq!(rest(&["-u", "-u", "-c", "print(1)"]), None);
    assert_eq!(rest(&["-u", "-I", "-u", "-c", "print(1)"]), None);
}

#[test]
fn unbuffered_output_admits_only_inline_code() {
    let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
    assert!(python_inline_eval_args(&words("-u -c print(1)")));
    assert!(!python_inline_eval_args(&words("-u -m arbitrary")));
    assert!(!python_inline_eval_args(&words("-u file.py")));
}
