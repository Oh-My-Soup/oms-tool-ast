//! Balanced delimiter tree (`TokenNode`) built from the pure-Rust language lexer.

use crate::{
    error::AstError,
    language::Language,
    lexer::{DelimKind, Token, TokenKind, lex_pattern, lex_source},
    line_index::ByteSpan,
};

/// Hard cap on nested delimiter (`()`, `[]`, `{}`) depth (`CS-37`).
pub const MAX_NESTING_DEPTH: usize = 256;

/// Structural token tree node: either an atomic token or a balanced delimiter group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenNode {
    /// Atomic token (identifier, literal, operator, lifetime, or pattern metavariable).
    Atom(Token),
    /// Balanced delimiter pair `(...)`, `[...]`, or `{...}` containing child nodes.
    Group {
        /// Delimiter kind.
        kind: DelimKind,
        /// Exact span of the opening delimiter byte.
        open_span: ByteSpan,
        /// Exact span of the closing delimiter byte.
        close_span: ByteSpan,
        /// Combined span `[open_span.start, close_span.end)`.
        span: ByteSpan,
        /// Structural children inside this delimiter pair.
        children: Vec<TokenNode>,
    },
}

impl TokenNode {
    /// Exact byte span covered by this node.
    pub const fn span(&self) -> ByteSpan {
        match self {
            Self::Atom(token) => token.span,
            Self::Group { span, .. } => *span,
        }
    }

    /// Returns `true` when `self` and `other` represent structurally identical syntax (ignoring
    /// whitespace, comments, and byte offsets).
    pub fn structural_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Atom(left), Self::Atom(right)) => {
                left.kind == right.kind && left.text == right.text
            }
            (
                Self::Group {
                    kind: left_kind,
                    children: left_children,
                    ..
                },
                Self::Group {
                    kind: right_kind,
                    children: right_children,
                    ..
                },
            ) => {
                left_kind == right_kind
                    && left_children.len() == right_children.len()
                    && left_children
                        .iter()
                        .zip(right_children.iter())
                        .all(|(left_child, right_child)| left_child.structural_eq(right_child))
            }
            _ => false,
        }
    }
}

/// Returns `true` when two node slices are structurally identical.
pub(crate) fn nodes_structural_eq(left: &[TokenNode], right: &[TokenNode]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(left_node, right_node)| left_node.structural_eq(right_node))
}

/// Parsed structural token tree of a source buffer plus any lexer/nesting diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTree {
    /// Language used to tokenize the buffer.
    pub language: Language,
    /// Top-level structural nodes.
    pub nodes: Vec<TokenNode>,
    /// Lexer and delimiter-balance diagnostics (empty when cleanly balanced).
    pub diagnostics: Vec<String>,
}

impl ParsedTree {
    /// Returns `true` if lexing or delimiter balancing encountered any syntax errors.
    pub fn has_errors(&self) -> bool {
        !self.diagnostics.is_empty()
    }
}

/// Parse source text into a balanced [`ParsedTree`] for `language`.
pub fn parse_source_tree(source: &str, language: Language) -> Result<ParsedTree, AstError> {
    let lexed = lex_source(source, language)?;
    build_tree(lexed.tokens, lexed.diagnostics, language, false)
}

/// Parse a pattern into a strictly balanced [`ParsedTree`] for `language`.
pub(crate) fn parse_pattern_tree(
    pattern: &str,
    language: Language,
) -> Result<Vec<TokenNode>, AstError> {
    let lexed = lex_pattern(pattern, language)?;
    if let Some(first_diag) = lexed.diagnostics.first() {
        return Err(AstError::InvalidPattern {
            reason: first_diag.clone(),
        });
    }
    let tree = build_tree(lexed.tokens, Vec::new(), language, true)?;
    Ok(tree.nodes)
}

struct OpenGroupFrame {
    kind: DelimKind,
    open_span: ByteSpan,
    children: Vec<TokenNode>,
}

fn build_tree(
    tokens: Vec<Token>,
    mut diagnostics: Vec<String>,
    language: Language,
    strict: bool,
) -> Result<ParsedTree, AstError> {
    let mut root_nodes: Vec<TokenNode> = Vec::new();
    let mut stack: Vec<OpenGroupFrame> = Vec::new();

    for token in tokens {
        match token.kind {
            TokenKind::OpenDelim(kind) => {
                if stack.len() >= MAX_NESTING_DEPTH {
                    return Err(AstError::LimitExceeded {
                        reason: format!(
                            "delimiter nesting depth exceeded hard limit of {MAX_NESTING_DEPTH}"
                        ),
                    });
                }
                stack.push(OpenGroupFrame {
                    kind,
                    open_span: token.span,
                    children: Vec::new(),
                });
            }
            TokenKind::CloseDelim(close_kind) => {
                if let Some(top) = stack.last() {
                    if top.kind == close_kind {
                        if let Some(frame) = stack.pop() {
                            let group = TokenNode::Group {
                                kind: frame.kind,
                                open_span: frame.open_span,
                                close_span: token.span,
                                span: ByteSpan::new(frame.open_span.start, token.span.end),
                                children: frame.children,
                            };
                            push_node(&mut root_nodes, &mut stack, group);
                        }
                        continue;
                    }
                    let msg = format!(
                        "mismatched delimiter: expected `{}` to close `{}` but found `{}` at byte {}",
                        top.kind.close_char(),
                        top.kind.open_char(),
                        close_kind.close_char(),
                        token.span.start
                    );
                    if strict {
                        return Err(AstError::InvalidPattern { reason: msg });
                    }
                    diagnostics.push(msg);
                    push_node(&mut root_nodes, &mut stack, TokenNode::Atom(token));
                } else {
                    let msg = format!(
                        "unmatched closing delimiter `{}` at byte {}",
                        close_kind.close_char(),
                        token.span.start
                    );
                    if strict {
                        return Err(AstError::InvalidPattern { reason: msg });
                    }
                    diagnostics.push(msg);
                    push_node(&mut root_nodes, &mut stack, TokenNode::Atom(token));
                }
            }
            _ => {
                push_node(&mut root_nodes, &mut stack, TokenNode::Atom(token));
            }
        }
    }

    // Drain any unclosed open delimiters in recovery mode (or fail closed in strict pattern mode).
    while let Some(frame) = stack.pop() {
        let msg = format!(
            "unclosed delimiter `{}` opened at byte {}",
            frame.kind.open_char(),
            frame.open_span.start
        );
        if strict {
            return Err(AstError::InvalidPattern { reason: msg });
        }
        diagnostics.push(msg);
        let open_atom = TokenNode::Atom(Token {
            kind: TokenKind::OpenDelim(frame.kind),
            span: frame.open_span,
            text: frame.kind.open_char().to_string(),
        });
        push_node(&mut root_nodes, &mut stack, open_atom);
        for child in frame.children {
            push_node(&mut root_nodes, &mut stack, child);
        }
    }

    Ok(ParsedTree {
        language,
        nodes: root_nodes,
        diagnostics,
    })
}

fn push_node(root_nodes: &mut Vec<TokenNode>, stack: &mut [OpenGroupFrame], node: TokenNode) {
    if let Some(top) = stack.last_mut() {
        top.children.push(node);
    } else {
        root_nodes.push(node);
    }
}
