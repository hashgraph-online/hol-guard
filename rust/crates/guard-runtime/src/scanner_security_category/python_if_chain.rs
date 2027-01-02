//! Incremental conditional-chain evaluation keeps one false arm, one true arm,
//! and one aggregate. The original lexical frame is updated only at completion.
use super::{branch, push, Findings, Frame, IfBranch, Node, Scope, Task};

pub(super) struct ChainCursor<'a> {
    branches: &'a [IfBranch],
    alternative: &'a [Node],
    root: usize,
    active: usize,
    accumulated: Option<Scope>,
}

impl<'a> ChainCursor<'a> {
    pub(super) fn new(branches: &'a [IfBranch], alternative: &'a [Node], scope: usize) -> Self {
        Self {
            branches,
            alternative,
            root: scope,
            active: scope,
            accumulated: None,
        }
    }
    pub(super) fn visit(self, stack: &mut Vec<Task<'a>>, out: &mut Findings) {
        if let Some((first, _)) = self.branches.split_first() {
            let active = self.active;
            stack.push(Task::ForkIfChain(self));
            stack.push(Task::Visit(&first.test, active));
        } else if let Some(joined) = self.accumulated {
            stack.push(Task::FinishIfChain(self.root, self.active, joined));
            push(stack, self.alternative, self.active);
        } else {
            out.incomplete = true;
        }
    }
    pub(super) fn fork(
        mut self,
        stack: &mut Vec<Task<'a>>,
        scopes: &mut Vec<Frame>,
        out: &mut Findings,
    ) {
        let Some((head, rest)) = self.branches.split_first() else {
            out.incomplete = true;
            return;
        };
        let first = branch(scopes, self.active);
        // Keep the original lexical frame frozen after its initial test;
        // subsequent tests already run in a branch with the right lexical link.
        if self.active == self.root {
            self.active = branch(scopes, self.active);
        }
        self.branches = rest;
        stack.push(Task::CollectIfArm(self, first));
        push(stack, &head.body, first);
    }
    pub(super) fn collect(mut self, arm: usize, stack: &mut Vec<Task<'a>>, scopes: &mut [Frame]) {
        let state = std::mem::take(&mut scopes[arm].state);
        let joined = if let Some(mut prior) = self.accumulated.take() {
            prior.merge_branch(&state);
            prior
        } else {
            state
        };
        self.accumulated = Some(joined);
        stack.push(Task::VisitIfChain(self));
    }
}
