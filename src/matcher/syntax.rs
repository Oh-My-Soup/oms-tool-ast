//! Operator precedence, postfix chain predicates, expression boundary checks, and generic
//! angle-bracket tracking used by [`crate::matcher`].

use crate::{
    language::Language,
    lexer::{DelimKind, Token, TokenKind},
    tree::TokenNode,
};

/// Precedence assigned to unary prefix operators (tighter than binary ops, looser than postfix).
const UNARY_PREFIX_PREC: u8 = 16;

/// Precedence assigned to postfix anchors (`.`, `?.`, `::`, `->`, `()`, `[]`).
const POSTFIX_ANCHOR_PREC: u8 = 20;

/// Precedence assigned to assignment operators.
const ASSIGN_ANCHOR_PREC: u8 = 1;

pub(super) const fn is_single_meta_node(node: &TokenNode) -> bool {
    matches!(
        node,
        TokenNode::Atom(Token {
            kind: TokenKind::MetaSingle(_) | TokenKind::MetaSingleWildcard,
            ..
        })
    )
}

pub(super) fn is_member_separator(node: &TokenNode) -> bool {
    matches!(
        node,
        TokenNode::Atom(Token {
            kind: TokenKind::Punct,
            text,
            ..
        }) if matches!(text.as_str(), "." | "?." | "::" | "->" | ".*" | "->*")
    )
}

pub(super) fn is_mid_postfix_chain(
    prev: &TokenNode,
    curr: &TokenNode,
    prev_closed_generic: bool,
    language: Language,
) -> bool {
    if is_member_separator(prev) {
        return true;
    }
    if matches!(
        curr,
        TokenNode::Group {
            kind: DelimKind::Paren | DelimKind::Bracket,
            ..
        }
    ) {
        if prev_closed_generic {
            return true;
        }
        return match prev {
            TokenNode::Group { .. } => true,
            TokenNode::Atom(Token {
                kind: TokenKind::Punct,
                text,
                ..
            }) => text == "!",
            TokenNode::Atom(Token {
                kind: TokenKind::Ident,
                text,
                ..
            }) => !language.is_statement_keyword(text) && !is_expr_prefix_keyword(text, language),
            TokenNode::Atom(_) => false,
        };
    }
    false
}

/// Returns `true` when `curr` is a `+`, `-`, `*`, or `&` immediately following a complete value
/// (meaning it is a binary operator rather than a unary prefix operator).
pub(super) fn is_binary_op_after_value(prev: &TokenNode, curr: &TokenNode) -> bool {
    is_value_ending_node(prev)
        && matches!(
            curr,
            TokenNode::Atom(Token {
                kind: TokenKind::Punct,
                text,
                ..
            }) if matches!(text.as_str(), "+" | "-" | "*" | "&")
        )
}

/// Effective precedence `(prec, is_right_assoc)` of the anchor immediately following a leading
/// `$VAR` pattern node, used to avoid starting a match in the middle of a higher-precedence
/// expression (e.g. matching `a == a` inside `1 + a == a`).
pub(super) fn leading_anchor_precedence(
    next_pat: Option<&TokenNode>,
    language: Language,
) -> Option<(u8, bool)> {
    let anchor = next_pat?;
    if is_postfix_anchor(anchor) {
        return Some((POSTFIX_ANCHOR_PREC, false));
    }
    if let Some(prec) = binary_operator_precedence(anchor, language) {
        return Some((prec, is_right_assoc_binary(anchor)));
    }
    if is_assignment_punct(anchor) {
        return Some((ASSIGN_ANCHOR_PREC, true));
    }
    None
}

/// Effective operator precedence of `nodes[prev_idx]` when deciding whether `nodes[prev_idx + 1]`
/// is bound more tightly on its left than by a pattern's anchor on its right.
pub(super) fn preceding_operator_precedence(
    nodes: &[TokenNode],
    prev_idx: usize,
    prev_closed_generic: bool,
    language: Language,
) -> Option<u8> {
    if prev_closed_generic {
        return None;
    }
    let prev = nodes.get(prev_idx)?;
    match prev {
        TokenNode::Atom(Token {
            kind: TokenKind::Punct,
            text,
            ..
        }) => match text.as_str() {
            "!" | "~" | "++" | "--" => Some(UNARY_PREFIX_PREC),
            "+" | "-" | "*" | "&" => {
                let prev_prev = prev_idx.checked_sub(1).and_then(|idx| nodes.get(idx));
                if prev_prev.is_some_and(is_value_ending_node) {
                    binary_operator_precedence(prev, language)
                } else {
                    Some(UNARY_PREFIX_PREC)
                }
            }
            _ => binary_operator_precedence(prev, language),
        },
        TokenNode::Atom(Token {
            kind: TokenKind::Ident,
            text,
            ..
        }) => match (language, text.as_str()) {
            (
                Language::TypeScript | Language::JavaScript,
                "typeof" | "void" | "delete" | "new" | "await",
            )
            | (Language::Cpp, "new" | "delete")
            | (Language::Java, "new")
            | (Language::Python, "await")
            | (Language::Rust, "ref" | "mut") => Some(UNARY_PREFIX_PREC),
            (Language::Python, "not") => Some(4),
            _ => binary_operator_precedence(prev, language),
        },
        TokenNode::Atom(_) | TokenNode::Group { .. } => None,
    }
}

fn is_right_assoc_binary(node: &TokenNode) -> bool {
    matches!(
        node,
        TokenNode::Atom(Token {
            kind: TokenKind::Punct,
            text,
            ..
        }) if text == "**"
    )
}

fn is_expr_prefix_keyword(ident: &str, language: Language) -> bool {
    match language {
        Language::Rust => matches!(ident, "in" | "as" | "ref" | "mut" | "move"),
        Language::TypeScript | Language::JavaScript => matches!(
            ident,
            "in" | "of" | "await" | "yield" | "new" | "typeof" | "delete" | "void" | "as"
        ),
        Language::Python => matches!(
            ident,
            "in" | "is" | "not" | "and" | "or" | "await" | "yield"
        ),
        Language::Cpp => matches!(ident, "new" | "delete" | "co_await" | "co_yield"),
        Language::Java => matches!(ident, "new" | "instanceof"),
        Language::Go | Language::CLang | Language::Json | Language::Toml => false,
    }
}

pub(super) fn is_hard_barrier_atom(node: &TokenNode) -> bool {
    matches!(
        node,
        TokenNode::Atom(Token {
            kind: TokenKind::Punct,
            text,
            ..
        }) if matches!(text.as_str(), ";" | ",")
    )
}

pub(super) fn is_statement_keyword_node(node: &TokenNode, language: Language) -> bool {
    matches!(
        node,
        TokenNode::Atom(Token {
            kind: TokenKind::Ident,
            text,
            ..
        }) if language.is_statement_keyword(text)
    )
}

pub(super) fn is_disallowed_expr_start(node: &TokenNode) -> bool {
    matches!(
        node,
        TokenNode::Atom(Token {
            kind: TokenKind::Punct,
            text,
            ..
        }) if !matches!(text.as_str(), "!" | "-" | "+" | "*" | "&" | "~" | "++" | "--" | "@")
    )
}

pub(super) fn is_postfix_anchor(node: &TokenNode) -> bool {
    match node {
        TokenNode::Group {
            kind: DelimKind::Paren | DelimKind::Bracket,
            ..
        } => true,
        TokenNode::Atom(Token {
            kind: TokenKind::Punct,
            text,
            ..
        }) => matches!(text.as_str(), "." | "?." | "::" | "->" | "!"),
        _ => false,
    }
}

pub(super) fn is_postfix_continuation(node: &TokenNode) -> bool {
    match node {
        TokenNode::Group {
            kind: DelimKind::Paren | DelimKind::Bracket,
            ..
        } => true,
        TokenNode::Atom(Token {
            kind: TokenKind::Punct,
            text,
            ..
        }) => matches!(text.as_str(), "." | "?." | "::" | "->" | "?" | "!"),
        _ => false,
    }
}

pub(super) fn is_postfix_chain_part(prev: &TokenNode, curr: &TokenNode) -> bool {
    if is_postfix_continuation(curr) {
        return true;
    }
    if is_member_separator(prev) {
        return matches!(
            curr,
            TokenNode::Atom(Token {
                kind: TokenKind::Ident | TokenKind::Number,
                ..
            })
        );
    }
    false
}

pub(super) fn is_value_ending_node(node: &TokenNode) -> bool {
    matches!(
        node,
        TokenNode::Group { .. }
            | TokenNode::Atom(Token {
                kind: TokenKind::Ident | TokenKind::Number | TokenKind::String | TokenKind::Char,
                ..
            })
    ) || matches!(
        node,
        TokenNode::Atom(Token {
            kind: TokenKind::Punct,
            text,
            ..
        }) if matches!(text.as_str(), "?" | "++" | "--")
    )
}

pub(super) fn is_expression_continuation_start(node: &TokenNode, language: Language) -> bool {
    if is_postfix_continuation(node) || binary_operator_precedence(node, language).is_some() {
        return true;
    }
    matches!(
        node,
        TokenNode::Atom(Token {
            kind: TokenKind::Punct,
            text,
            ..
        }) if matches!(text.as_str(), "?" | ":")
    ) || matches!(
        node,
        TokenNode::Atom(Token {
            kind: TokenKind::Ident,
            text,
            ..
        }) if matches!(text.as_str(), "and" | "or")
    )
}

/// Returns `true` when `curr` terminates a trailing expression at `angle_depth == 0`
/// (e.g. Python/case/ternary `:`, Rust match-arm `=>`, or non-Rust ternary `?` after a binary
/// operator).
pub(super) fn is_trailing_expr_terminator(
    curr: &TokenNode,
    prev_op_prec: Option<u8>,
    ternary_depth: usize,
    language: Language,
) -> bool {
    let TokenNode::Atom(Token {
        kind: TokenKind::Punct,
        text,
        ..
    }) = curr
    else {
        return false;
    };
    match text.as_str() {
        ":" => ternary_depth == 0,
        "=>" => prev_op_prec.is_some() || matches!(language, Language::Rust),
        "?" => prev_op_prec.is_some() && !matches!(language, Language::Rust),
        _ => false,
    }
}

pub(super) const fn supports_ternary_question(language: Language) -> bool {
    matches!(
        language,
        Language::TypeScript
            | Language::JavaScript
            | Language::CLang
            | Language::Cpp
            | Language::Java
    )
}

pub(super) fn is_assignment_punct(node: &TokenNode) -> bool {
    matches!(
        node,
        TokenNode::Atom(Token {
            kind: TokenKind::Punct,
            text,
            ..
        }) if matches!(
            text.as_str(),
            "=" | ":=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>="
                | ">>>=" | "&&=" | "||=" | "??=" | "**=" | "//="
        )
    )
}

pub(super) fn binary_operator_precedence(node: &TokenNode, language: Language) -> Option<u8> {
    let rust_python_go = matches!(language, Language::Rust | Language::Python | Language::Go);
    match node {
        TokenNode::Atom(Token {
            kind: TokenKind::Punct,
            text,
            ..
        }) => match text.as_str() {
            ".." | "..=" => Some(1),
            "||" | "??" => Some(2),
            "&&" => Some(3),
            "|" => Some(if rust_python_go { 8 } else { 4 }),
            "^" => Some(if rust_python_go { 9 } else { 5 }),
            "&" => Some(if rust_python_go { 10 } else { 6 }),
            "&^" => Some(10),
            "==" | "!=" | "===" | "!==" => Some(7),
            "<" | "<=" | ">" | ">=" | "<=>" => Some(if rust_python_go { 7 } else { 8 }),
            "<<" | ">>" | ">>>" => Some(if rust_python_go { 11 } else { 9 }),
            "+" | "-" => Some(if rust_python_go { 12 } else { 10 }),
            "*" | "/" | "%" | "//" => Some(if rust_python_go { 13 } else { 11 }),
            "**" => Some(if rust_python_go { 14 } else { 12 }),
            _ => None,
        },
        TokenNode::Atom(Token {
            kind: TokenKind::Ident,
            text,
            ..
        }) => match (language, text.as_str()) {
            (Language::Python, "or") => Some(2),
            (Language::Python, "and") => Some(3),
            (Language::Python, "in" | "is") => Some(7),
            (Language::TypeScript | Language::JavaScript, "in" | "instanceof")
            | (Language::Java, "instanceof") => Some(8),
            (Language::Rust | Language::TypeScript, "as") => Some(15),
            _ => None,
        },
        _ => None,
    }
}

pub(super) fn node_matches_literal_anchor(target: &TokenNode, anchor: &TokenNode) -> bool {
    match (target, anchor) {
        (TokenNode::Atom(left), TokenNode::Atom(right)) => {
            left.kind == right.kind && left.text == right.text
        }
        _ => false,
    }
}

/// Validate that a single-node metavariable capture `span` is non-empty and does not cross a
/// top-level `,` or `;` outside balanced generic `<...>` arguments.
pub(super) fn is_valid_single_span(span: &[TokenNode], language: Language) -> bool {
    if span.is_empty() {
        return false;
    }
    let mut angle_depth: usize = 0;
    for (idx, node) in span.iter().enumerate() {
        if angle_depth == 0 {
            if is_hard_barrier_atom(node) {
                return false;
            }
            if is_statement_keyword_node(node, language) {
                return false;
            }
        }
        let Some(next_depth) = step_generic_angle_depth(span, idx, angle_depth) else {
            return false;
        };
        angle_depth = next_depth;
    }
    angle_depth == 0
}

pub(super) fn is_valid_leading_span(
    span: &[TokenNode],
    next_pat: Option<&TokenNode>,
    language: Language,
) -> bool {
    if span.is_empty() {
        return false;
    }
    let mut angle_depth: usize = 0;
    let mut last_closed_generic = false;
    for (idx, node) in span.iter().enumerate() {
        if angle_depth == 0 {
            if is_hard_barrier_atom(node) {
                return false;
            }
            if is_statement_keyword_node(node, language) {
                return false;
            }
        }
        let Some(next_depth) = step_generic_angle_depth(span, idx, angle_depth) else {
            return false;
        };
        last_closed_generic = angle_depth > 0 && next_depth == 0;
        angle_depth = next_depth;
    }
    if angle_depth != 0 {
        return false;
    }

    // Never end a leading expression on a dangling operator/separator (e.g. `foo.` before `.bar`),
    // while permitting a closing generic `>` / `>>` (e.g. `Vec<i32>` before `::new()`).
    if let Some(last) = span.last() {
        if is_member_separator(last)
            || (!last_closed_generic && binary_operator_precedence(last, language).is_some())
        {
            return false;
        }
    }
    if next_pat.is_some_and(is_postfix_anchor) {
        if let Some(first) = span.first() {
            if is_disallowed_expr_start(first) {
                return false;
            }
        }
    }
    true
}

/// Precompute which indices in `nodes` close a balanced generic `<...>` argument list.
pub(super) fn compute_generic_closer_flags(nodes: &[TokenNode]) -> Vec<bool> {
    let mut flags = vec![false; nodes.len()];
    let mut angle_depth: usize = 0;
    for idx in 0..nodes.len() {
        let next_depth = step_generic_angle_depth(nodes, idx, angle_depth).unwrap_or(0);
        if angle_depth > 0 && next_depth == 0 {
            if let Some(slot) = flags.get_mut(idx) {
                *slot = true;
            }
        }
        angle_depth = next_depth;
    }
    flags
}

/// Update tracked generic angle-bracket depth `<...>` across `nodes[idx]`.
///
/// Returns `None` when a multi-close token (`>>` or `>>>`) closes more brackets than were opened
/// within the current span (e.g. starting inside `::<Vec<i32>>` at `Vec` where `>>` closes both
/// `Vec<` and the outer `::<`).
pub(super) fn step_generic_angle_depth(
    nodes: &[TokenNode],
    idx: usize,
    current_depth: usize,
) -> Option<usize> {
    let Some(TokenNode::Atom(tok)) = nodes.get(idx) else {
        return Some(current_depth);
    };
    if tok.kind != TokenKind::Punct {
        return Some(current_depth);
    }
    match tok.text.as_str() {
        "<" => {
            if current_depth > 0 || looks_like_generic_open(nodes, idx) {
                Some(current_depth.saturating_add(1))
            } else {
                Some(0)
            }
        }
        ">" => Some(current_depth.saturating_sub(1)),
        ">>" => {
            if current_depth == 0 {
                Some(0)
            } else {
                current_depth.checked_sub(2)
            }
        }
        ">>>" => {
            if current_depth == 0 {
                Some(0)
            } else {
                current_depth.checked_sub(3)
            }
        }
        _ => Some(current_depth),
    }
}

pub(super) fn looks_like_generic_open(nodes: &[TokenNode], open_idx: usize) -> bool {
    let Some(open_node) = nodes.get(open_idx) else {
        return false;
    };
    if !matches!(
        open_node,
        TokenNode::Atom(Token {
            kind: TokenKind::Punct,
            text,
            ..
        }) if text == "<"
    ) {
        return false;
    }
    let Some(prev_idx) = open_idx.checked_sub(1) else {
        return false;
    };
    let Some(TokenNode::Atom(prev_tok)) = nodes.get(prev_idx) else {
        return false;
    };
    let is_turbofish_prefix = prev_tok.kind == TokenKind::Punct && prev_tok.text == "::";
    let is_attached_ident =
        prev_tok.kind == TokenKind::Ident && prev_tok.span.end == open_node.span().start;
    if !is_turbofish_prefix && !is_attached_ident {
        return false;
    }

    let mut depth: usize = 1;
    let mut probe = open_idx.saturating_add(1);
    let max_lookahead = open_idx.saturating_add(64).min(nodes.len());
    while probe < max_lookahead {
        let Some(node) = nodes.get(probe) else {
            break;
        };
        if let TokenNode::Atom(tok) = node {
            if tok.kind == TokenKind::Punct {
                match tok.text.as_str() {
                    "<" => depth = depth.saturating_add(1),
                    ">" => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return true;
                        }
                    }
                    ">>" => {
                        depth = depth.saturating_sub(2);
                        if depth == 0 {
                            return true;
                        }
                    }
                    ">>>" => {
                        depth = depth.saturating_sub(3);
                        if depth == 0 {
                            return true;
                        }
                    }
                    ";" | "&&" | "||" | "==" | "!=" | "===" | "!==" => return false,
                    _ => {}
                }
            }
        }
        probe = probe.saturating_add(1);
    }
    false
}
