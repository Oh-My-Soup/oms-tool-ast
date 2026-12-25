//! Operator precedence, postfix chain predicates, expression boundary checks, and generic
//! angle-bracket tracking used by [`crate::matcher`].

use crate::{
    language::Language,
    lexer::{DelimKind, Token, TokenKind},
    tree::TokenNode,
};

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

pub(super) fn is_mid_postfix_chain(prev: &TokenNode, curr: &TokenNode, language: Language) -> bool {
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
            }) => !language.is_statement_keyword(text) && !is_expr_prefix_keyword(text),
            TokenNode::Atom(_) => false,
        };
    }
    false
}

fn is_expr_prefix_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "in" | "of"
            | "is"
            | "not"
            | "and"
            | "or"
            | "await"
            | "yield"
            | "new"
            | "typeof"
            | "delete"
            | "void"
            | "as"
            | "ref"
            | "mut"
            | "move"
    )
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

pub(super) fn is_expression_continuation_start(node: &TokenNode) -> bool {
    if is_postfix_continuation(node) || binary_operator_precedence(node).is_some() {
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

pub(super) fn binary_operator_precedence(node: &TokenNode) -> Option<u8> {
    match node {
        TokenNode::Atom(Token {
            kind: TokenKind::Punct,
            text,
            ..
        }) => match text.as_str() {
            "||" | "??" => Some(2),
            "&&" => Some(3),
            "|" => Some(4),
            "^" => Some(5),
            "&" => Some(6),
            "==" | "!=" | "===" | "!==" => Some(7),
            "<" | "<=" | ">" | ">=" | "<=>" => Some(8),
            "<<" | ">>" | ">>>" => Some(9),
            "+" | "-" => Some(10),
            "*" | "/" | "%" | "//" => Some(11),
            "**" => Some(12),
            _ => None,
        },
        TokenNode::Atom(Token {
            kind: TokenKind::Ident,
            text,
            ..
        }) => match text.as_str() {
            "or" => Some(2),
            "and" => Some(3),
            "in" | "is" => Some(8),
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
        angle_depth = update_generic_angle_depth(span, idx, angle_depth);
    }
    angle_depth == 0
}

pub(super) fn is_valid_leading_span(
    span: &[TokenNode],
    next_pat: Option<&TokenNode>,
    language: Language,
) -> bool {
    if !is_valid_single_span(span, language) {
        return false;
    }
    // Never end a leading expression on a dangling operator/separator (e.g. `foo.` before `.bar`).
    if let Some(last) = span.last() {
        if is_member_separator(last) || binary_operator_precedence(last).is_some() {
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

/// Update tracked generic angle-bracket depth `<...>` across `nodes[idx]`.
///
/// Only opens a generic `<` when immediately attached (no whitespace) to a preceding identifier
/// or `::` and a matching `>` exists before any `;` or logical operator — cleanly distinguishing
/// `Result<i32, String>` and `foo::<A, B>(1)` from binary comparison `a < b, c > d`.
pub(super) fn update_generic_angle_depth(
    nodes: &[TokenNode],
    idx: usize,
    current_depth: usize,
) -> usize {
    let Some(TokenNode::Atom(tok)) = nodes.get(idx) else {
        return current_depth;
    };
    if tok.kind != TokenKind::Punct {
        return current_depth;
    }
    match tok.text.as_str() {
        "<" => {
            if current_depth > 0 || looks_like_generic_open(nodes, idx) {
                current_depth.saturating_add(1)
            } else {
                0
            }
        }
        ">" => current_depth.saturating_sub(1),
        ">>" => current_depth.saturating_sub(2),
        ">>>" => current_depth.saturating_sub(3),
        _ => current_depth,
    }
}

fn looks_like_generic_open(nodes: &[TokenNode], open_idx: usize) -> bool {
    let Some(open_node) = nodes.get(open_idx) else {
        return false;
    };
    let Some(prev_idx) = open_idx.checked_sub(1) else {
        return false;
    };
    let Some(TokenNode::Atom(prev_tok)) = nodes.get(prev_idx) else {
        return false;
    };
    // Require immediate attachment (`Result<`, `foo::<`) to avoid confusing `a < b, c > d`.
    if prev_tok.span.end != open_node.span().start {
        return false;
    }
    let valid_prefix = prev_tok.kind == TokenKind::Ident
        || (prev_tok.kind == TokenKind::Punct && prev_tok.text == "::");
    if !valid_prefix {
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
