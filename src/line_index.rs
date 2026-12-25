//! Byte spans, 1-based line/column positions, and fast binary-search line indexing.

use serde::{Deserialize, Serialize};

/// Half-open UTF-8 byte span `[start, end)` within a source buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ByteSpan {
    /// Start byte offset (inclusive).
    pub start: usize,
    /// End byte offset (exclusive).
    pub end: usize,
}

impl ByteSpan {
    /// Construct a new [`ByteSpan`].
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// Length of the span in bytes.
    pub const fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` when the span is empty (`start >= end`).
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }

    /// Safely slice `source` at this span, returning `None` if out of bounds or not on UTF-8 char
    /// boundaries.
    pub fn slice(self, source: &str) -> Option<&str> {
        source.get(self.start..self.end)
    }
}

/// 1-based line and UTF-8 character column position in a source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SourcePos {
    /// 1-based line number.
    pub line: u32,
    /// 1-based UTF-8 character column within `line`.
    pub col: u32,
}

/// Full source location combining byte offsets and 1-based line/column coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SourceSpan {
    /// Half-open byte range in the source text.
    pub bytes: ByteSpan,
    /// 1-based start position.
    pub start: SourcePos,
    /// 1-based end position (exclusive).
    pub end: SourcePos,
}

/// Precomputed table of line-start byte offsets for `O(log N)` byte-to-line/col lookup.
#[derive(Debug, Clone)]
pub struct LineIndex<'src> {
    source: &'src str,
    line_starts: Vec<usize>,
}

impl<'src> LineIndex<'src> {
    /// Index all line starts in `source`.
    pub fn new(source: &'src str) -> Self {
        let mut line_starts = vec![0usize];
        for (idx, byte) in source.bytes().enumerate() {
            if byte == b'\n' {
                line_starts.push(idx.saturating_add(1));
            }
        }
        Self {
            source,
            line_starts,
        }
    }

    /// Convert a UTF-8 byte offset into a 1-based [`SourcePos`].
    pub fn position(&self, byte_offset: usize) -> SourcePos {
        let clamped = byte_offset.min(self.source.len());
        let line_idx = self
            .line_starts
            .partition_point(|&start| start <= clamped)
            .saturating_sub(1);
        let line_start = self.line_starts.get(line_idx).copied().unwrap_or(0);
        let col_slice = self.source.get(line_start..clamped).unwrap_or_default();
        let col_chars = col_slice.chars().count();
        SourcePos {
            line: u32::try_from(line_idx.saturating_add(1)).unwrap_or(u32::MAX),
            col: u32::try_from(col_chars.saturating_add(1)).unwrap_or(u32::MAX),
        }
    }

    /// Convert a [`ByteSpan`] into a [`SourceSpan`].
    pub fn span(&self, bytes: ByteSpan) -> SourceSpan {
        SourceSpan {
            bytes,
            start: self.position(bytes.start),
            end: self.position(bytes.end),
        }
    }

    /// Returns `true` if any newline (`\n`) occurs strictly between `earlier_end` and `later_start`.
    pub fn has_newline_between(&self, earlier_end: usize, later_start: usize) -> bool {
        if later_start <= earlier_end {
            return false;
        }
        self.source
            .as_bytes()
            .get(earlier_end..later_start.min(self.source.len()))
            .is_some_and(|gap| gap.contains(&b'\n'))
    }
}
