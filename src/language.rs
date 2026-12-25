//! Supported programming and configuration languages, extension inference, and lexer syntax
//! properties.

use std::{fmt, path::Path};

use serde::{Deserialize, Serialize};

use crate::error::AstError;

/// Comma-separated list of supported canonical language identifiers.
pub const SUPPORTED_LANGUAGES_LIST: &str =
    "rust, typescript, javascript, python, go, c, cpp, java, json, toml";

/// Language supported by the pure-Rust structural tokenizer and matcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    /// Rust (`.rs`).
    Rust,
    /// TypeScript (`.ts`, `.tsx`, `.mts`, `.cts`).
    TypeScript,
    /// JavaScript (`.js`, `.jsx`, `.mjs`, `.cjs`).
    JavaScript,
    /// Python (`.py`, `.pyi`).
    Python,
    /// Go (`.go`).
    Go,
    /// C (`.c`, `.h`).
    #[serde(rename = "c")]
    CLang,
    /// C++ (`.cc`, `.cpp`, `.cxx`, `.hpp`, `.hh`, `.hxx`, `.cu`, `.cuh`).
    Cpp,
    /// Java (`.java`).
    Java,
    /// JSON and JSONC (`.json`, `.jsonc`).
    Json,
    /// TOML (`.toml`).
    Toml,
}

impl Language {
    /// All canonical languages supported by `oms-tool-ast`.
    pub const ALL: &'static [Self] = &[
        Self::Rust,
        Self::TypeScript,
        Self::JavaScript,
        Self::Python,
        Self::Go,
        Self::CLang,
        Self::Cpp,
        Self::Java,
        Self::Json,
        Self::Toml,
    ];

    /// Canonical lowercase name of this language.
    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::JavaScript => "javascript",
            Self::Python => "python",
            Self::Go => "go",
            Self::CLang => "c",
            Self::Cpp => "cpp",
            Self::Java => "java",
            Self::Json => "json",
            Self::Toml => "toml",
        }
    }

    /// Resolve a language from an explicit alias (case-insensitive).
    pub fn parse_alias(raw: &str) -> Result<Self, AstError> {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "rust" | "rs" => Ok(Self::Rust),
            "typescript" | "ts" | "tsx" | "mts" | "cts" => Ok(Self::TypeScript),
            "javascript" | "js" | "jsx" | "mjs" | "cjs" => Ok(Self::JavaScript),
            "python" | "py" | "pyi" => Ok(Self::Python),
            "go" | "golang" => Ok(Self::Go),
            "c" => Ok(Self::CLang),
            "cpp" | "c++" | "cxx" | "cc" | "hpp" | "hxx" | "hh" | "cuda" => Ok(Self::Cpp),
            "java" => Ok(Self::Java),
            "json" | "jsonc" => Ok(Self::Json),
            "toml" => Ok(Self::Toml),
            _ => Err(AstError::UnsupportedLanguage {
                language: raw.to_owned(),
                supported: SUPPORTED_LANGUAGES_LIST,
            }),
        }
    }

    /// Infer a language from a relative file path's extension, returning `None` if unknown.
    pub fn from_path(path: &str) -> Option<Self> {
        let ext = Path::new(path)
            .extension()
            .and_then(|value| value.to_str())?
            .to_ascii_lowercase();
        match ext.as_str() {
            "rs" => Some(Self::Rust),
            "ts" | "tsx" | "mts" | "cts" => Some(Self::TypeScript),
            "js" | "jsx" | "mjs" | "cjs" => Some(Self::JavaScript),
            "py" | "pyi" => Some(Self::Python),
            "go" => Some(Self::Go),
            "c" | "h" => Some(Self::CLang),
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "cu" | "cuh" => Some(Self::Cpp),
            "java" => Some(Self::Java),
            "json" | "jsonc" => Some(Self::Json),
            "toml" => Some(Self::Toml),
            _ => None,
        }
    }

    /// Whether a file inferred as `self` should be included when the caller explicitly requested
    /// `requested_lang` (e.g., `.h` inferred as C is included when `lang: "cpp"` is requested,
    /// and `.js`/`.jsx` files are compatible with `typescript` when explicitly selected).
    pub const fn compatible_with_override(self, requested_lang: Self) -> bool {
        if self as u8 == requested_lang as u8 {
            return true;
        }
        matches!(
            (self, requested_lang),
            (Self::CLang, Self::Cpp) | (Self::JavaScript, Self::TypeScript)
        )
    }

    /// Returns whether `ident` is a statement-opening keyword in this language that should not
    /// be swallowed into the start of a leading expression metavariable (`$A == $A`, `$OBJ.f()`).
    pub(crate) fn is_statement_keyword(self, ident: &str) -> bool {
        match self {
            Self::Rust => matches!(
                ident,
                "let"
                    | "const"
                    | "static"
                    | "fn"
                    | "pub"
                    | "struct"
                    | "enum"
                    | "trait"
                    | "impl"
                    | "mod"
                    | "use"
                    | "type"
                    | "where"
                    | "if"
                    | "else"
                    | "for"
                    | "while"
                    | "loop"
                    | "match"
                    | "return"
                    | "break"
                    | "continue"
                    | "extern"
                    | "unsafe"
            ),
            Self::TypeScript | Self::JavaScript => matches!(
                ident,
                "let"
                    | "const"
                    | "var"
                    | "function"
                    | "class"
                    | "interface"
                    | "type"
                    | "enum"
                    | "import"
                    | "export"
                    | "from"
                    | "if"
                    | "else"
                    | "for"
                    | "while"
                    | "do"
                    | "switch"
                    | "case"
                    | "default"
                    | "return"
                    | "throw"
                    | "try"
                    | "catch"
                    | "finally"
                    | "break"
                    | "continue"
            ),
            Self::Python => matches!(
                ident,
                "def"
                    | "class"
                    | "import"
                    | "from"
                    | "as"
                    | "if"
                    | "elif"
                    | "else"
                    | "for"
                    | "while"
                    | "return"
                    | "yield"
                    | "raise"
                    | "try"
                    | "except"
                    | "finally"
                    | "with"
                    | "pass"
                    | "break"
                    | "continue"
                    | "assert"
                    | "del"
                    | "global"
                    | "nonlocal"
            ),
            Self::Go => matches!(
                ident,
                "package"
                    | "import"
                    | "func"
                    | "type"
                    | "struct"
                    | "interface"
                    | "var"
                    | "const"
                    | "if"
                    | "else"
                    | "for"
                    | "range"
                    | "switch"
                    | "case"
                    | "default"
                    | "select"
                    | "return"
                    | "defer"
                    | "go"
                    | "break"
                    | "continue"
                    | "goto"
                    | "fallthrough"
            ),
            Self::CLang | Self::Cpp | Self::Java => matches!(
                ident,
                "if" | "else"
                    | "for"
                    | "while"
                    | "do"
                    | "switch"
                    | "case"
                    | "default"
                    | "return"
                    | "break"
                    | "continue"
                    | "goto"
                    | "struct"
                    | "enum"
                    | "union"
                    | "typedef"
                    | "class"
                    | "interface"
                    | "namespace"
                    | "using"
                    | "template"
                    | "public"
                    | "private"
                    | "protected"
                    | "package"
                    | "import"
                    | "try"
                    | "catch"
                    | "finally"
                    | "throw"
                    | "throws"
            ),
            Self::Json | Self::Toml => false,
        }
    }

    pub(crate) const fn has_line_slash_comments(self) -> bool {
        !matches!(self, Self::Python | Self::Toml)
    }

    pub(crate) const fn has_block_slash_comments(self) -> bool {
        !matches!(self, Self::Python | Self::Toml)
    }

    pub(crate) const fn has_nested_block_comments(self) -> bool {
        matches!(self, Self::Rust)
    }

    pub(crate) const fn has_hash_comments(self) -> bool {
        matches!(self, Self::Python | Self::Toml)
    }

    pub(crate) const fn has_single_quoted_strings(self) -> bool {
        matches!(self, Self::TypeScript | Self::JavaScript | Self::Python)
    }

    pub(crate) const fn has_char_literals(self) -> bool {
        matches!(
            self,
            Self::Rust | Self::Go | Self::CLang | Self::Cpp | Self::Java
        )
    }

    pub(crate) const fn has_rust_lifetimes(self) -> bool {
        matches!(self, Self::Rust)
    }

    pub(crate) const fn has_rust_raw_strings(self) -> bool {
        matches!(self, Self::Rust)
    }

    pub(crate) const fn has_python_strings(self) -> bool {
        matches!(self, Self::Python)
    }

    pub(crate) const fn has_go_raw_strings(self) -> bool {
        matches!(self, Self::Go)
    }

    pub(crate) const fn has_js_template_strings(self) -> bool {
        matches!(self, Self::TypeScript | Self::JavaScript)
    }

    pub(crate) const fn has_js_regex_literals(self) -> bool {
        matches!(self, Self::TypeScript | Self::JavaScript)
    }

    pub(crate) const fn has_cpp_raw_strings(self) -> bool {
        matches!(self, Self::Cpp)
    }

    pub(crate) const fn has_java_text_blocks(self) -> bool {
        matches!(self, Self::Java)
    }

    pub(crate) const fn has_toml_strings(self) -> bool {
        matches!(self, Self::Toml)
    }

    pub(crate) const fn allows_dollar_in_ident(self) -> bool {
        matches!(self, Self::TypeScript | Self::JavaScript | Self::Java)
    }
}

impl fmt::Display for Language {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.canonical_name())
    }
}
