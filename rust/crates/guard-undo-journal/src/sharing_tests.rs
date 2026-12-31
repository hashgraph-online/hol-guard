use std::sync::atomic::{AtomicUsize, Ordering};

use super::share;
use crate::{JournalError, Limit};

#[test]
fn parts_come_back_in_order_and_each_item_is_done_once() {
    for count in [0, 1, 2, 7, 8, 100, 101] {
        let items: Vec<usize> = (0..count).collect();
        let done = AtomicUsize::new(0);
        let doubled = share(&items, 2, |part| {
            done.fetch_add(part.len(), Ordering::SeqCst);
            Ok(part.iter().map(|item| item * 2).collect())
        })
        .unwrap();
        assert_eq!(
            doubled,
            items.iter().map(|item| item * 2).collect::<Vec<_>>()
        );
        assert_eq!(done.load(Ordering::SeqCst), count);
    }
}

#[test]
fn one_failing_part_fails_the_whole() {
    let items: Vec<usize> = (0..100).collect();
    let failed = share(&items, 2, |part| {
        if part.contains(&60) {
            Err(JournalError::OverBudget(Limit::Time))
        } else {
            Ok(part.to_vec())
        }
    });
    assert!(matches!(failed, Err(JournalError::OverBudget(Limit::Time))));
}
