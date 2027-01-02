//! Transitive load membership from direct, parser-observed function boundaries.
use super::python_arguments::UsedMask;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub(super) struct DirectNames {
    pub names: Vec<u32>,
    pub children: Vec<usize>,
}

pub(super) fn build(
    graph: &BTreeMap<usize, DirectNames>,
    width: usize,
    name_count: usize,
) -> Result<BTreeMap<usize, Arc<UsedMask>>, &'static str> {
    build_bounded(
        graph,
        width,
        name_count,
        128 * 1024 * 1024,
        32 * 1024 * 1024,
    )
}

fn build_bounded(
    graph: &BTreeMap<usize, DirectNames>,
    width: usize,
    name_count: usize,
    mut work: usize,
    mut retained: usize,
) -> Result<BTreeMap<usize, Arc<UsedMask>>, &'static str> {
    const INVALID: &str = "invalid scanner name membership graph";
    if width != name_count.div_ceil(8) {
        return Err(INVALID);
    }
    let mut masks = BTreeMap::<usize, Arc<UsedMask>>::new();
    let mut parents = BTreeSet::new();
    for (&id, node) in graph.iter().rev() {
        // Conservative overhead for one map entry, parent marker, Arc and
        // mask descriptor, even when a child mask is shared.
        retained = retained.checked_sub(128).ok_or(INVALID)?;
        work = work
            .checked_sub(
                node.names
                    .len()
                    .checked_add(node.children.len())
                    .ok_or(INVALID)?
                    + 1,
            )
            .ok_or(INVALID)?;
        if node.names.windows(2).any(|w| w[0] >= w[1])
            || node.names.last().is_some_and(|&i| i as usize >= name_count)
            || node.children.windows(2).any(|w| w[0] >= w[1])
            || node
                .children
                .iter()
                .any(|&child| child <= id || !parents.insert(child) || !masks.contains_key(&child))
        {
            return Err(INVALID);
        }
        if node.names.is_empty() && node.children.len() == 1 {
            masks.insert(id, masks[&node.children[0]].clone());
            continue;
        }
        let count = node
            .children
            .iter()
            .try_fold(node.names.len(), |sum, child| match masks[child].as_ref() {
                UsedMask::Sparse(indices) => sum.checked_add(indices.len()),
                UsedMask::Dense(_) => Some(width),
            })
            .ok_or(INVALID)?;
        let mask = if count.saturating_mul(4) >= width {
            work = work
                .checked_sub(width.checked_mul(node.children.len() + 1).ok_or(INVALID)?)
                .ok_or(INVALID)?;
            retained = retained.checked_sub(width).ok_or(INVALID)?;
            let mut bits = vec![0u8; width];
            for &i in &node.names {
                bits[i as usize / 8] |= 1 << (i % 8);
            }
            for child in &node.children {
                match masks[child].as_ref() {
                    UsedMask::Sparse(indices) => {
                        for &i in indices {
                            bits[i as usize / 8] |= 1 << (i % 8);
                        }
                    }
                    UsedMask::Dense(other) => {
                        for (a, b) in bits.iter_mut().zip(other) {
                            *a |= b;
                        }
                    }
                }
            }
            UsedMask::Dense(bits)
        } else {
            // Sorting sparse indices has logarithmic comparison cost.
            work = work
                .checked_sub(
                    count
                        .saturating_mul(4)
                        .saturating_mul(count.max(1).ilog2() as usize + 1),
                )
                .ok_or(INVALID)?;
            // Reserve/charge the largest temporary sparse buffer before copying.
            retained = retained
                .checked_sub(count.checked_mul(4).ok_or(INVALID)?)
                .ok_or(INVALID)?;
            let mut indices = Vec::with_capacity(count);
            indices.extend(&node.names);
            for child in &node.children {
                if let UsedMask::Sparse(other) = masks[child].as_ref() {
                    indices.extend(other);
                } else {
                    return Err(INVALID);
                }
            }
            indices.sort_unstable();
            indices.dedup();
            retained = retained
                .checked_sub(indices.capacity().saturating_sub(count).saturating_mul(4))
                .ok_or(INVALID)?;
            UsedMask::Sparse(indices)
        };
        masks.insert(id, Arc::new(mask));
    }
    Ok(masks)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn member(mask: &UsedMask, i: u32) -> bool {
        match mask {
            UsedMask::Sparse(rows) => rows.binary_search(&i).is_ok(),
            UsedMask::Dense(rows) => rows[i as usize / 8] & (1 << (i % 8)) != 0,
        }
    }
    #[test]
    fn nested_dense_membership_is_shared_and_exact() {
        let n = 10000usize;
        let graph = (1..=200)
            .map(|id| {
                (
                    id,
                    DirectNames {
                        names: if id == 200 {
                            (0..n as u32).collect()
                        } else {
                            vec![]
                        },
                        children: if id < 200 { vec![id + 1] } else { vec![] },
                    },
                )
            })
            .collect();
        let masks = build(&graph, n.div_ceil(8), n).unwrap();
        assert!(masks.values().all(|mask| Arc::ptr_eq(mask, &masks[&200])));
        assert!((0..n as u32).all(|i| member(&masks[&1], i)));
    }
    #[test]
    fn work_and_storage_exhaustion_refuse_before_returning_membership() {
        let graph = BTreeMap::from([(
            1,
            DirectNames {
                names: (0..1000).collect(),
                children: vec![],
            },
        )]);
        assert!(build_bounded(&graph, 125, 1000, 100, 10000).is_err());
        assert!(build_bounded(&graph, 125, 1000, 10000, 128).is_err());
        assert!(build_bounded(&graph, 125, 1000, 10000, 10000).is_ok());
    }
    #[test]
    fn distinct_nested_memberships_and_sparse_siblings_are_exact() {
        let graph = BTreeMap::from([
            (
                1,
                DirectNames {
                    names: vec![0],
                    children: vec![2, 3],
                },
            ),
            (
                2,
                DirectNames {
                    names: vec![1],
                    children: vec![4],
                },
            ),
            (
                3,
                DirectNames {
                    names: vec![3],
                    children: vec![],
                },
            ),
            (
                4,
                DirectNames {
                    names: (10..500).collect(),
                    children: vec![],
                },
            ),
        ]);
        let masks = build(&graph, 125, 1000).unwrap();
        for i in 0..1000 {
            assert_eq!(member(&masks[&1], i), matches!(i, 0 | 1 | 3 | 10..=499));
            assert_eq!(member(&masks[&2], i), matches!(i, 1 | 10..=499));
            assert_eq!(member(&masks[&3], i), i == 3);
        }
        let invalid = BTreeMap::from([
            (
                1,
                DirectNames {
                    names: vec![],
                    children: vec![3],
                },
            ),
            (
                2,
                DirectNames {
                    names: vec![],
                    children: vec![3],
                },
            ),
            (
                3,
                DirectNames {
                    names: vec![],
                    children: vec![],
                },
            ),
        ]);
        assert!(build(&invalid, 1, 1).is_err());
    }
}
