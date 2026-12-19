//! The segments that can stand on one side of a pipe.

use super::*;

impl Evaluation<'_> {
    /// The segments that can stand on one side of a pipe. Each side is a
    /// single segment, so an `all.v1` side keeps only the segments every
    /// child matched. Its ordinary evidence lists each child's segments
    /// across the whole command, which paired a pipe with a segment that
    /// failed a child: in `echo a | ssh -n web-1; echo b | ssh web-2` a
    /// consumer of "ssh, and a client that reads its input" took `ssh -n`
    /// from the first child and reported that harmless pipe as evidence.
    pub(super) fn pipeline_side(&mut self, index: usize) -> MatchResult {
        let program = self.program;
        let Matcher::All(children) = &program.nodes[index].matcher else {
            return self.evaluate(index);
        };
        let mut shared: Option<BTreeSet<usize>> = None;
        for child in children {
            let values: BTreeSet<usize> = self.pipeline_side(*child)?.iter().copied().collect();
            let kept = match shared {
                None => values,
                Some(previous) => previous.intersection(&values).copied().collect(),
            };
            let empty = kept.is_empty();
            shared = Some(kept);
            if empty {
                break;
            }
        }
        Ok(Arc::from(
            shared.unwrap_or_default().into_iter().collect::<Vec<_>>(),
        ))
    }
}
