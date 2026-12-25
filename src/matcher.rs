//! Pure-Rust structural token-tree matcher supporting single (`$VAR`, `$_`) and variadic
//! (`$$$ARGS`, `$$$`) metavariables, repeated-metavariable structural equality, operator-aware
//! expression boundaries, and bounded match step budgets (`CS-37`).

mod materialize;
mod syntax;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use self::materialize::MAX_MATERIALIZED_MATCH_BYTES;
pub(crate) use self::materialize::{MatchMaterialization, truncate_utf8_with_ellipsis};
use self::{
    materialize::{
        full_match_byte_size, materialize_captures, materialize_truncated_captures,
        materialized_ast_match_bytes,
    },
    syntax::{
        binary_operator_precedence, compute_generic_closer_flags, is_assignment_punct,
        is_binary_op_after_value, is_disallowed_expr_start, is_expression_continuation_start,
        is_hard_barrier_atom, is_mid_postfix_chain, is_postfix_anchor, is_postfix_chain_part,
        is_postfix_continuation, is_single_meta_node, is_statement_keyword_node,
        is_trailing_expr_terminator, is_valid_leading_span, is_valid_single_span,
        is_value_ending_node, leading_anchor_precedence, looks_like_generic_open,
        node_matches_literal_anchor, preceding_operator_precedence, step_generic_angle_depth,
        supports_ternary_question,
    },
};
use crate::{
    error::AstError,
    language::Language,
    lexer::{DelimKind, TokenKind},
    line_index::{ByteSpan, LineIndex, SourceSpan},
    pattern::{CompiledPattern, MetaVarName},
    tree::{ParsedTree, TokenNode, nodes_structural_eq, parse_source_tree},
};

/// Maximum backtracking matcher steps permitted per source file (`CS-37`).
pub const MAX_MATCH_STEPS_PER_FILE: usize = 200_000;

/// A single structural AST match within one source buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstMatch {
    /// Exact byte and 1-based line/column span of the match.
    pub span: SourceSpan,
    /// Exact matched source text.
    pub text: String,
    /// Captured metavariable bindings (`NAME` -> exact captured source slice).
    pub captures: BTreeMap<MetaVarName, String>,
}

/// Result of searching a single in-memory source string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSearchReport {
    /// Matches ordered by `(byte_start, byte_end)`.
    pub matches: Vec<AstMatch>,
    /// Whether `max_matches` or [`MAX_MATCH_STEPS_PER_FILE`] stopped collection early.
    pub limit_reached: bool,
    /// Whether [`MAX_MATCH_STEPS_PER_FILE`] was exhausted during backtracking search.
    pub steps_exhausted: bool,
    /// Lexer, delimiter-balance, or matcher-budget warnings observed in the source.
    pub warnings: Vec<String>,
}

/// Search `source` (parsed as `language`) for structural matches of `pattern`, collecting at most
/// `max_matches` hits while enforcing [`MAX_MATERIALIZED_MATCH_BYTES`] fail-closed (`CS-37`).
pub fn find_in_source(
    source: &str,
    language: Language,
    pattern: &CompiledPattern,
    max_matches: usize,
) -> Result<SourceSearchReport, AstError> {
    find_in_source_with_materialization(
        source,
        language,
        pattern,
        max_matches,
        MatchMaterialization::Full {
            max_total_bytes: MAX_MATERIALIZED_MATCH_BYTES,
        },
    )
}

pub(crate) fn find_in_source_with_materialization(
    source: &str,
    language: Language,
    pattern: &CompiledPattern,
    max_matches: usize,
    materialization: MatchMaterialization,
) -> Result<SourceSearchReport, AstError> {
    let tree = parse_source_tree(source, language)?;
    let line_index = LineIndex::new(source);
    find_in_tree(
        source,
        &tree,
        &line_index,
        pattern,
        max_matches,
        materialization,
    )
}

pub(crate) fn find_in_tree(
    source: &str,
    tree: &ParsedTree,
    line_index: &LineIndex<'_>,
    pattern: &CompiledPattern,
    max_matches: usize,
    materialization: MatchMaterialization,
) -> Result<SourceSearchReport, AstError> {
    let mut ctx = MatchSearchCtx {
        source,
        language: tree.language,
        line_index,
        pattern: &pattern.nodes,
        max_matches,
        steps_remaining: MAX_MATCH_STEPS_PER_FILE,
        materialization,
        materialized_bytes: 0,
        budget_exceeded: None,
        matches: Vec::new(),
        limit_reached: false,
        steps_exhausted: false,
    };

    ctx.search_slice(&tree.nodes);

    if let Some(cap) = ctx.budget_exceeded {
        return Err(AstError::LimitExceeded {
            reason: format!("materialized match and capture bytes exceeded budget of {cap} bytes"),
        });
    }

    // Deterministic order by (start, end); deduplicate identical spans.
    ctx.matches.sort_by(|left, right| {
        left.span
            .bytes
            .start
            .cmp(&right.span.bytes.start)
            .then_with(|| left.span.bytes.end.cmp(&right.span.bytes.end))
    });
    ctx.matches.dedup_by(|left, right| {
        left.span.bytes == right.span.bytes && left.captures == right.captures
    });

    let mut warnings = tree.diagnostics.clone();
    if ctx.steps_exhausted {
        ctx.limit_reached = true;
        warnings.push(format!(
            "matcher step budget ({MAX_MATCH_STEPS_PER_FILE}) exhausted; search results may be incomplete"
        ));
    }

    Ok(SourceSearchReport {
        matches: ctx.matches,
        limit_reached: ctx.limit_reached,
        steps_exhausted: ctx.steps_exhausted,
        warnings,
    })
}

struct MatchSearchCtx<'src> {
    source: &'src str,
    language: Language,
    line_index: &'src LineIndex<'src>,
    pattern: &'src [TokenNode],
    max_matches: usize,
    steps_remaining: usize,
    materialization: MatchMaterialization,
    materialized_bytes: usize,
    budget_exceeded: Option<usize>,
    matches: Vec<AstMatch>,
    limit_reached: bool,
    steps_exhausted: bool,
}

type Bindings<'tree> = BTreeMap<MetaVarName, &'tree [TokenNode]>;

impl MatchSearchCtx<'_> {
    fn consume_step(&mut self) -> bool {
        if self.steps_remaining == 0 {
            self.steps_exhausted = true;
            self.limit_reached = true;
            return false;
        }
        self.steps_remaining = self.steps_remaining.saturating_sub(1);
        true
    }

    fn search_slice<'tree>(&mut self, nodes: &'tree [TokenNode]) {
        if self.limit_reached || self.steps_exhausted {
            return;
        }

        let leading_is_meta = self.pattern.first().is_some_and(is_single_meta_node);
        let generic_closers = if leading_is_meta {
            compute_generic_closer_flags(nodes)
        } else {
            Vec::new()
        };
        let leading_anchor_prec = if leading_is_meta {
            leading_anchor_precedence(self.pattern.get(1), self.language)
        } else {
            None
        };

        for start_idx in 0..nodes.len() {
            if self.limit_reached || self.steps_exhausted {
                return;
            }
            if !self.consume_step() {
                return;
            }

            // Never start a leading expression metavariable in the middle of a member/postfix
            // chain (e.g. `bar` after `.`, `(1)` in `fetch(1).unwrap()`, `()` in
            // `x.parse::<i32>().unwrap()`, or `[0]` in `items[0].unwrap()`), or immediately
            // after an operator that binds tighter on the left than the pattern anchor on the
            // right (e.g. `a == a` inside `1 + a == a` or `!a == a`).
            if leading_is_meta && start_idx > 0 {
                let prev_idx = start_idx.saturating_sub(1);
                if let (Some(prev_node), Some(curr_node)) =
                    (nodes.get(prev_idx), nodes.get(start_idx))
                {
                    let prev_closed_generic =
                        generic_closers.get(prev_idx).copied().unwrap_or(false);
                    if is_mid_postfix_chain(
                        prev_node,
                        curr_node,
                        prev_closed_generic,
                        self.language,
                    ) || is_binary_op_after_value(prev_node, curr_node)
                    {
                        continue;
                    }
                    if let Some((anchor_prec, right_assoc)) = leading_anchor_prec {
                        if let Some(prev_prec) = preceding_operator_precedence(
                            nodes,
                            prev_idx,
                            prev_closed_generic,
                            self.language,
                        ) {
                            if prev_prec > anchor_prec || (!right_assoc && prev_prec == anchor_prec)
                            {
                                continue;
                            }
                        }
                    }
                }
            }

            let mut env: Bindings<'tree> = BTreeMap::new();
            if let Some(end_idx) =
                self.match_sequence(nodes, start_idx, self.pattern, 0, false, &mut env)
            {
                if end_idx > start_idx {
                    if self.matches.len() >= self.max_matches {
                        self.limit_reached = true;
                        return;
                    }
                    if let (Some(first_node), Some(last_node)) =
                        (nodes.get(start_idx), nodes.get(end_idx.saturating_sub(1)))
                    {
                        let byte_span =
                            ByteSpan::new(first_node.span().start, last_node.span().end);
                        self.push_match(byte_span, &env);
                        if self.budget_exceeded.is_some() {
                            return;
                        }
                    }
                }
            }
        }

        // Recurse into every balanced delimiter group to find nested matches.
        for node in nodes {
            if self.limit_reached || self.steps_exhausted {
                return;
            }
            if let TokenNode::Group { children, .. } = node {
                self.search_slice(children);
            }
        }
    }

    fn match_sequence<'tree>(
        &mut self,
        nodes: &'tree [TokenNode],
        node_idx: usize,
        pat: &[TokenNode],
        pat_idx: usize,
        full_slice: bool,
        env: &mut Bindings<'tree>,
    ) -> Option<usize> {
        if !self.consume_step() {
            return None;
        }

        let Some(pat_node) = pat.get(pat_idx) else {
            return if !full_slice || node_idx == nodes.len() {
                Some(node_idx)
            } else {
                None
            };
        };

        match pat_node {
            TokenNode::Atom(pat_tok) => match &pat_tok.kind {
                TokenKind::MetaSingle(name) => self.match_single_meta(
                    nodes,
                    node_idx,
                    pat,
                    pat_idx,
                    full_slice,
                    Some(name),
                    env,
                ),
                TokenKind::MetaSingleWildcard => {
                    self.match_single_meta(nodes, node_idx, pat, pat_idx, full_slice, None, env)
                }
                TokenKind::MetaMulti(name) => self.match_multi_meta(
                    nodes,
                    node_idx,
                    pat,
                    pat_idx,
                    full_slice,
                    Some(name),
                    env,
                ),
                TokenKind::MetaMultiWildcard => {
                    self.match_multi_meta(nodes, node_idx, pat, pat_idx, full_slice, None, env)
                }
                _ => {
                    let Some(TokenNode::Atom(target_tok)) = nodes.get(node_idx) else {
                        return None;
                    };
                    if target_tok.kind == pat_tok.kind && target_tok.text == pat_tok.text {
                        self.match_sequence(
                            nodes,
                            node_idx.saturating_add(1),
                            pat,
                            pat_idx.saturating_add(1),
                            full_slice,
                            env,
                        )
                    } else {
                        None
                    }
                }
            },
            TokenNode::Group {
                kind: pat_kind,
                children: pat_children,
                ..
            } => {
                let Some(TokenNode::Group {
                    kind: target_kind,
                    children: target_children,
                    ..
                }) = nodes.get(node_idx)
                else {
                    return None;
                };
                if target_kind != pat_kind {
                    return None;
                }
                let saved_env = env.clone();
                if self
                    .match_sequence(target_children, 0, pat_children, 0, true, env)
                    .is_some()
                {
                    if let Some(final_idx) = self.match_sequence(
                        nodes,
                        node_idx.saturating_add(1),
                        pat,
                        pat_idx.saturating_add(1),
                        full_slice,
                        env,
                    ) {
                        return Some(final_idx);
                    }
                }
                *env = saved_env;
                None
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "recursive matcher threads explicit slice indices and bindings without shared mutable globals"
    )]
    fn match_single_meta<'tree>(
        &mut self,
        nodes: &'tree [TokenNode],
        node_idx: usize,
        pat: &[TokenNode],
        pat_idx: usize,
        full_slice: bool,
        name: Option<&MetaVarName>,
        env: &mut Bindings<'tree>,
    ) -> Option<usize> {
        let is_last_pat = pat_idx.saturating_add(1) == pat.len();
        let next_pat = pat.get(pat_idx.saturating_add(1));
        let prev_pat = pat_idx
            .checked_sub(1)
            .and_then(|prev_idx| pat.get(prev_idx));

        // Case 1: Already bound -> enforce structural equality with prior binding.
        if let Some(var_name) = name {
            if let Some(&bound) = env.get(var_name) {
                let end_idx = node_idx.checked_add(bound.len())?;
                let candidate = nodes.get(node_idx..end_idx)?;
                if !nodes_structural_eq(candidate, bound) {
                    return None;
                }
                // For a trailing top-level `$VAR` (e.g. `$A == $A`), verify the RHS expression
                // terminates at `end_idx` instead of matching a prefix of `a + 1`, `a.len()`,
                // `a[0]`, or `a()`.
                if !full_slice && is_last_pat {
                    let trailing_end =
                        self.compute_trailing_single_end(nodes, node_idx, prev_pat)?;
                    if trailing_end != end_idx {
                        return None;
                    }
                    return Some(end_idx);
                }
                return self.match_sequence(
                    nodes,
                    end_idx,
                    pat,
                    pat_idx.saturating_add(1),
                    full_slice,
                    env,
                );
            }
        }

        if node_idx >= nodes.len() {
            return None;
        }

        // Case 2: Last element inside a balanced Group -> must consume remaining children.
        if full_slice && is_last_pat {
            let candidate = nodes.get(node_idx..)?;
            if !is_valid_single_span(candidate, self.language) {
                return None;
            }
            let saved_env = env.clone();
            if let Some(var_name) = name {
                env.insert(var_name.clone(), candidate);
            }
            if self
                .match_sequence(
                    nodes,
                    nodes.len(),
                    pat,
                    pat_idx.saturating_add(1),
                    full_slice,
                    env,
                )
                .is_some()
            {
                return Some(nodes.len());
            }
            *env = saved_env;
            return None;
        }

        // Case 3: Trailing `$VAR` at top-level -> consume one bounded maximal expression.
        if !full_slice && is_last_pat {
            let end_idx = self.compute_trailing_single_end(nodes, node_idx, prev_pat)?;
            let candidate = nodes.get(node_idx..end_idx)?;
            if let Some(var_name) = name {
                env.insert(var_name.clone(), candidate);
            }
            return Some(end_idx);
        }

        // Case 4: Leading top-level `$VAR` followed by an anchor (`$OBJ.unwrap()`, `$A == $A`).
        if !full_slice && pat_idx == 0 {
            let max_end = self.compute_leading_single_max_end(nodes, node_idx, next_pat)?;
            // Prefer maximal valid expression receiver up to the anchor (e.g. `foo.bar()` over `foo`).
            for end_idx in (node_idx.saturating_add(1)..=max_end).rev() {
                if !self.consume_step() {
                    return None;
                }
                let Some(candidate) = nodes.get(node_idx..end_idx) else {
                    continue;
                };
                if !is_valid_leading_span(candidate, next_pat, self.language) {
                    continue;
                }
                let saved_env = env.clone();
                if let Some(var_name) = name {
                    env.insert(var_name.clone(), candidate);
                }
                if let Some(final_idx) = self.match_sequence(
                    nodes,
                    end_idx,
                    pat,
                    pat_idx.saturating_add(1),
                    full_slice,
                    env,
                ) {
                    return Some(final_idx);
                }
                *env = saved_env;
            }
            return None;
        }

        // Case 5: Interior `$VAR` followed by another pattern node (shortest non-empty match).
        let max_end = self.compute_interior_single_max_end(nodes, node_idx, next_pat);
        for end_idx in node_idx.saturating_add(1)..=max_end {
            if !self.consume_step() {
                return None;
            }
            let Some(candidate) = nodes.get(node_idx..end_idx) else {
                break;
            };
            if !is_valid_single_span(candidate, self.language) {
                continue;
            }
            let saved_env = env.clone();
            if let Some(var_name) = name {
                env.insert(var_name.clone(), candidate);
            }
            if let Some(final_idx) = self.match_sequence(
                nodes,
                end_idx,
                pat,
                pat_idx.saturating_add(1),
                full_slice,
                env,
            ) {
                return Some(final_idx);
            }
            *env = saved_env;
        }

        None
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "recursive matcher threads explicit slice indices and bindings without shared mutable globals"
    )]
    fn match_multi_meta<'tree>(
        &mut self,
        nodes: &'tree [TokenNode],
        node_idx: usize,
        pat: &[TokenNode],
        pat_idx: usize,
        full_slice: bool,
        name: Option<&MetaVarName>,
        env: &mut Bindings<'tree>,
    ) -> Option<usize> {
        // Already bound -> enforce structural equality with prior variadic binding.
        if let Some(var_name) = name {
            if let Some(&bound) = env.get(var_name) {
                let end_idx = node_idx.checked_add(bound.len())?;
                let candidate = nodes.get(node_idx..end_idx)?;
                if nodes_structural_eq(candidate, bound) {
                    return self.match_sequence(
                        nodes,
                        end_idx,
                        pat,
                        pat_idx.saturating_add(1),
                        full_slice,
                        env,
                    );
                }
                return None;
            }
        }

        let is_last_pat = pat_idx.saturating_add(1) == pat.len();
        if full_slice && is_last_pat {
            let candidate = nodes.get(node_idx..).unwrap_or_default();
            let saved_env = env.clone();
            if let Some(var_name) = name {
                env.insert(var_name.clone(), candidate);
            }
            if self
                .match_sequence(
                    nodes,
                    nodes.len(),
                    pat,
                    pat_idx.saturating_add(1),
                    full_slice,
                    env,
                )
                .is_some()
            {
                return Some(nodes.len());
            }
            *env = saved_env;
            return None;
        }

        // Non-greedy 0..N expansion bounded by step budget.
        for end_idx in node_idx..=nodes.len() {
            if !self.consume_step() {
                return None;
            }
            let Some(candidate) = nodes.get(node_idx..end_idx) else {
                break;
            };
            let saved_env = env.clone();
            if let Some(var_name) = name {
                env.insert(var_name.clone(), candidate);
            }
            if let Some(final_idx) = self.match_sequence(
                nodes,
                end_idx,
                pat,
                pat_idx.saturating_add(1),
                full_slice,
                env,
            ) {
                return Some(final_idx);
            }
            *env = saved_env;
        }

        None
    }

    /// Compute the exclusive end index for a trailing top-level `$VAR` expression.
    fn compute_trailing_single_end(
        &self,
        nodes: &[TokenNode],
        start_idx: usize,
        prev_pat: Option<&TokenNode>,
    ) -> Option<usize> {
        let first = nodes.get(start_idx)?;
        if is_hard_barrier_atom(first) {
            return None;
        }
        if is_statement_keyword_node(first, self.language) {
            return None;
        }

        let prev_op_prec =
            prev_pat.and_then(|node| binary_operator_precedence(node, self.language));

        // If the trailing `$VAR` starts with a `{ ... }` block (e.g. `const f = () => { ... }`
        // or JSON `"deps": { ... }`), capture that block (plus any same-line postfix chain).
        if matches!(
            first,
            TokenNode::Group {
                kind: DelimKind::Brace,
                ..
            }
        ) {
            let mut end_idx = start_idx.saturating_add(1);
            while let Some(next_node) = nodes.get(end_idx) {
                let prev_node = nodes.get(end_idx.saturating_sub(1))?;
                if self
                    .line_index
                    .has_newline_between(prev_node.span().end, next_node.span().start)
                {
                    break;
                }
                if is_postfix_continuation(next_node) {
                    end_idx = end_idx.saturating_add(1);
                } else {
                    break;
                }
            }
            return Some(end_idx);
        }

        let mut end_idx = start_idx;
        let mut angle_depth: usize = 0;
        let mut ternary_depth: usize = 0;
        let has_ternary = supports_ternary_question(self.language);

        while let Some(curr) = nodes.get(end_idx) {
            let opens_generic = angle_depth == 0 && looks_like_generic_open(nodes, end_idx);
            if end_idx > start_idx {
                if angle_depth == 0 && is_hard_barrier_atom(curr) {
                    break;
                }
                if angle_depth == 0 && is_statement_keyword_node(curr, self.language) {
                    break;
                }
                if angle_depth == 0
                    && is_trailing_expr_terminator(curr, prev_op_prec, ternary_depth, self.language)
                {
                    break;
                }
                let prev = nodes.get(end_idx.saturating_sub(1))?;

                // Stop before a `{ ... }` block following a complete expression value (e.g.
                // `if x == y { ... }`).
                if angle_depth == 0
                    && matches!(
                        curr,
                        TokenNode::Group {
                            kind: DelimKind::Brace,
                            ..
                        }
                    )
                    && is_value_ending_node(prev)
                {
                    break;
                }

                // Respect operator precedence relative to the operator immediately preceding `$VAR`
                // (so `$A == $B` in `x == y && z == w` stops `$B` before `&&`), without breaking
                // on generic `<...>` argument lists like `x.parse::<i32>()`.
                if angle_depth == 0 && !opens_generic {
                    if let (Some(bound_prec), Some(curr_prec)) = (
                        prev_op_prec,
                        binary_operator_precedence(curr, self.language),
                    ) {
                        if curr_prec <= bound_prec {
                            break;
                        }
                    }
                    if prev_op_prec.is_some() && is_assignment_punct(curr) {
                        break;
                    }
                }

                // Stop across a newline when the previous token finished a complete value and the
                // next token does not continue an expression (handles Python, JS/TS, Go, TOML).
                if angle_depth == 0
                    && self
                        .line_index
                        .has_newline_between(prev.span().end, curr.span().start)
                    && is_value_ending_node(prev)
                    && !is_expression_continuation_start(curr, self.language)
                {
                    break;
                }
            }

            if angle_depth == 0 && has_ternary && prev_op_prec.is_none() {
                if let TokenNode::Atom(tok) = curr {
                    if tok.kind == TokenKind::Punct {
                        if tok.text == "?" {
                            ternary_depth = ternary_depth.saturating_add(1);
                        } else if tok.text == ":" {
                            ternary_depth = ternary_depth.saturating_sub(1);
                        }
                    }
                }
            }

            let Some(next_depth) = step_generic_angle_depth(nodes, end_idx, angle_depth) else {
                break;
            };
            angle_depth = next_depth;
            end_idx = end_idx.saturating_add(1);
        }

        (end_idx > start_idx).then_some(end_idx)
    }

    /// Compute the exclusive upper bound for a leading top-level `$VAR` followed by `next_pat`.
    fn compute_leading_single_max_end(
        &self,
        nodes: &[TokenNode],
        start_idx: usize,
        next_pat: Option<&TokenNode>,
    ) -> Option<usize> {
        let first = nodes.get(start_idx)?;
        if is_hard_barrier_atom(first) || is_statement_keyword_node(first, self.language) {
            return None;
        }
        if is_disallowed_expr_start(first) {
            return None;
        }

        let postfix_only = next_pat.is_some_and(is_postfix_anchor);
        let anchor_op_prec =
            next_pat.and_then(|node| binary_operator_precedence(node, self.language));
        let anchor_is_assign = next_pat.is_some_and(is_assignment_punct);

        let mut cursor = start_idx;
        let mut angle_depth: usize = 0;

        while let Some(curr) = nodes.get(cursor) {
            let opens_generic = angle_depth == 0 && looks_like_generic_open(nodes, cursor);
            if cursor > start_idx {
                if angle_depth == 0 && is_hard_barrier_atom(curr) {
                    break;
                }
                if angle_depth == 0 && is_statement_keyword_node(curr, self.language) {
                    break;
                }
                let prev = nodes.get(cursor.saturating_sub(1))?;

                if angle_depth == 0
                    && self
                        .line_index
                        .has_newline_between(prev.span().end, curr.span().start)
                    && is_value_ending_node(prev)
                    && !is_expression_continuation_start(curr, self.language)
                {
                    break;
                }

                if angle_depth == 0 && !opens_generic {
                    if postfix_only {
                        if !is_postfix_chain_part(prev, curr) {
                            break;
                        }
                    } else if anchor_is_assign {
                        if is_assignment_punct(curr)
                            || binary_operator_precedence(curr, self.language).is_some()
                        {
                            break;
                        }
                    } else if let Some(bound_prec) = anchor_op_prec {
                        if is_assignment_punct(curr) {
                            break;
                        }
                        if let Some(curr_prec) = binary_operator_precedence(curr, self.language) {
                            if curr_prec <= bound_prec {
                                break;
                            }
                        }
                    }
                }
            }

            let Some(next_depth) = step_generic_angle_depth(nodes, cursor, angle_depth) else {
                break;
            };
            angle_depth = next_depth;
            cursor = cursor.saturating_add(1);
        }

        (cursor > start_idx).then_some(cursor)
    }

    /// Compute the exclusive upper bound for an interior `$VAR` followed by `next_pat`.
    fn compute_interior_single_max_end(
        &self,
        nodes: &[TokenNode],
        start_idx: usize,
        next_pat: Option<&TokenNode>,
    ) -> usize {
        let mut cursor = start_idx;
        let mut angle_depth: usize = 0;

        while let Some(curr) = nodes.get(cursor) {
            if cursor > start_idx && angle_depth == 0 {
                if is_hard_barrier_atom(curr) {
                    break;
                }
                if is_statement_keyword_node(curr, self.language)
                    && !next_pat.is_some_and(|anchor| node_matches_literal_anchor(curr, anchor))
                {
                    break;
                }
            }
            if cursor == start_idx && is_hard_barrier_atom(curr) {
                break;
            }
            let Some(next_depth) = step_generic_angle_depth(nodes, cursor, angle_depth) else {
                break;
            };
            angle_depth = next_depth;
            cursor = cursor.saturating_add(1);
        }
        cursor
    }

    fn fail_materialization_budget(&mut self, cap: usize) {
        self.budget_exceeded = Some(cap);
        self.limit_reached = true;
        self.matches.clear();
    }

    fn push_match(&mut self, byte_span: ByteSpan, env: &Bindings<'_>) {
        let raw_text = byte_span.slice(self.source).unwrap_or_default();
        match self.materialization {
            MatchMaterialization::Full { max_total_bytes } => {
                let Some(needed_bytes) = full_match_byte_size(self.source, raw_text, env) else {
                    self.fail_materialization_budget(max_total_bytes);
                    return;
                };
                let Some(next_total) = self
                    .materialized_bytes
                    .checked_add(needed_bytes)
                    .filter(|&total| total <= max_total_bytes)
                else {
                    self.fail_materialization_budget(max_total_bytes);
                    return;
                };
                self.materialized_bytes = next_total;
                let captures = materialize_captures(self.source, env);
                self.matches.push(AstMatch {
                    span: self.line_index.span(byte_span),
                    text: raw_text.to_owned(),
                    captures,
                });
            }
            MatchMaterialization::Truncated {
                max_text_bytes,
                max_captures_total_bytes,
                max_total_bytes,
            } => {
                let text = truncate_utf8_with_ellipsis(raw_text, max_text_bytes);
                let captures = materialize_truncated_captures(
                    self.source,
                    env,
                    max_text_bytes,
                    max_captures_total_bytes,
                );
                let Some(match_bytes) = materialized_ast_match_bytes(&text, &captures) else {
                    self.fail_materialization_budget(max_total_bytes);
                    return;
                };
                let Some(next_total) = self
                    .materialized_bytes
                    .checked_add(match_bytes)
                    .filter(|&total| total <= max_total_bytes)
                else {
                    self.fail_materialization_budget(max_total_bytes);
                    return;
                };
                self.materialized_bytes = next_total;
                self.matches.push(AstMatch {
                    span: self.line_index.span(byte_span),
                    text,
                    captures,
                });
            }
        }
    }
}
