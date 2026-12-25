//! Behavior-named unit & structural engine tests covering Rust, TypeScript/JS, Python, Go,
//! C/C++/Java, JSON/TOML, metavariable captures, identity constraints, rewrites, overlaps,
//! and explicit resource bounds (`CS-37`, `CS-53`, `CS-84`).

use oms_tool_ast::{
    AstError, CompiledPattern, Language, MAX_NESTING_DEPTH, MAX_PATTERN_BYTES, MetaVarName,
    RewriteOptions, RewriteRule, find_in_source, rewrite_source, unified_diff,
};

fn mv(name: &str) -> MetaVarName {
    MetaVarName::parse(name).unwrap()
}

#[test]
fn rust_call_matching_ignores_line_nested_block_comments_and_raw_strings() {
    let source = r##"
// old_fn(comment_arg)
/* outer /* inner old_fn(nested_comment) */ still comment old_fn(outer_comment) */
const PLAIN: &str = "old_fn(string_arg)";
const RAW: &str = r#"old_fn(raw_string_arg)"#;
const BYTES: &[u8] = br#"old_fn(byte_raw_arg)"#;

fn demo<'a>(input: &'a str, ch: char) -> i32 {
    let quote = 'a';
    let esc = '\n';
    let _ = (input, ch, quote, esc);
    old_fn(alpha + 1, compute(2, 3))
}
"##;

    let pat = CompiledPattern::compile("old_fn($$$ARGS)", Language::Rust).unwrap();
    let report = find_in_source(source, Language::Rust, &pat, 50).unwrap();
    assert_eq!(report.warnings, Vec::<String>::new());
    assert_eq!(report.matches.len(), 1);
    assert_eq!(report.matches[0].text, "old_fn(alpha + 1, compute(2, 3))");
    assert_eq!(
        report.matches[0]
            .captures
            .get(&mv("ARGS"))
            .map(String::as_str),
        Some("alpha + 1, compute(2, 3)")
    );

    let rule = RewriteRule::compile("old_fn($$$ARGS)", "new_fn($$$ARGS)", Language::Rust).unwrap();
    let rewritten = rewrite_source(
        "demo.rs",
        source,
        Language::Rust,
        &[rule],
        RewriteOptions::default(),
    )
    .unwrap();
    assert_eq!(rewritten.replacements.len(), 1);
    assert!(rewritten.rewritten.contains("// old_fn(comment_arg)"));
    assert!(
        rewritten
            .rewritten
            .contains(r##"r#"old_fn(raw_string_arg)"#"##)
    );
    assert!(
        rewritten
            .rewritten
            .contains("new_fn(alpha + 1, compute(2, 3))")
    );
}

#[test]
fn rust_function_signature_and_generic_return_type_capture() {
    let source = r"
pub fn load_items(path: &str, limit: usize) -> Result<Vec<String>, std::io::Error> {
    let items = Vec::new();
    Ok(items)
}
";
    let pat =
        CompiledPattern::compile("fn $NAME($$$ARGS) -> $RET { $$$BODY }", Language::Rust).unwrap();
    let report = find_in_source(source, Language::Rust, &pat, 10).unwrap();
    assert_eq!(report.matches.len(), 1);
    let caps = &report.matches[0].captures;
    assert_eq!(
        caps.get(&mv("NAME")).map(String::as_str),
        Some("load_items")
    );
    assert_eq!(
        caps.get(&mv("ARGS")).map(String::as_str),
        Some("path: &str, limit: usize")
    );
    assert_eq!(
        caps.get(&mv("RET")).map(String::as_str),
        Some("Result<Vec<String>, std::io::Error>")
    );
    assert!(
        caps.get(&mv("BODY"))
            .is_some_and(|body| body.contains("Ok(items)"))
    );
}

#[test]
fn rust_postfix_receiver_capture_and_unwrap_to_question_mark_rewrite() {
    let source = r"
fn compute(a: i32) -> Result<i32, Error> {
    let first = a + client.fetch(1).unwrap();
    let second = (first + 2).checked_add(3).unwrap();
    let third = items[0].unwrap();
    return (second + third).checked_sub(1).unwrap();
}
";
    let rule = RewriteRule::compile("$OBJ.unwrap()", "$OBJ?", Language::Rust).unwrap();
    let report = rewrite_source(
        "lib.rs",
        source,
        Language::Rust,
        &[rule],
        RewriteOptions::default(),
    )
    .unwrap();
    assert_eq!(report.replacements.len(), 4);
    assert_eq!(report.replacements[0].before, "client.fetch(1).unwrap()");
    assert_eq!(report.replacements[0].after, "client.fetch(1)?");
    assert_eq!(
        report.replacements[1].before,
        "(first + 2).checked_add(3).unwrap()"
    );
    assert_eq!(report.replacements[1].after, "(first + 2).checked_add(3)?");
    assert_eq!(report.replacements[2].before, "items[0].unwrap()");
    assert_eq!(report.replacements[2].after, "items[0]?");
    assert_eq!(
        report.replacements[3].before,
        "(second + third).checked_sub(1).unwrap()"
    );
    assert_eq!(
        report.replacements[3].after,
        "(second + third).checked_sub(1)?"
    );
    assert!(
        report
            .rewritten
            .contains("let first = a + client.fetch(1)?;")
    );
    assert!(
        report
            .rewritten
            .contains("return (second + third).checked_sub(1)?;")
    );
}

#[test]
fn typescript_imports_arrow_functions_template_strings_and_regex_literals() {
    let source = r#"
// console.log("in line comment")
/* console.log("in block comment") */
import { useState, useEffect } from "react";
const regexWithUnbalancedParen = /foo(bar\/baz/gi;
const tpl = `console.log(${value}) and ${`nested`}`;
const add = (left: number, right: number) => left + right
const run = (name: string) => {
    console.log("hello", name);
    return add(1, 2);
};
"#;

    let import_pat = CompiledPattern::compile(
        r#"import { $$$IMPORTS } from "react""#,
        Language::TypeScript,
    )
    .unwrap();
    let import_hits = find_in_source(source, Language::TypeScript, &import_pat, 10).unwrap();
    assert_eq!(import_hits.warnings, Vec::<String>::new());
    assert_eq!(import_hits.matches.len(), 1);
    assert_eq!(
        import_hits.matches[0]
            .captures
            .get(&mv("IMPORTS"))
            .map(String::as_str),
        Some("useState, useEffect")
    );

    let log_pat = CompiledPattern::compile("console.log($$$ARGS)", Language::TypeScript).unwrap();
    let log_hits = find_in_source(source, Language::TypeScript, &log_pat, 10).unwrap();
    assert_eq!(log_hits.matches.len(), 1);
    assert_eq!(
        log_hits.matches[0]
            .captures
            .get(&mv("ARGS"))
            .map(String::as_str),
        Some(r#""hello", name"#)
    );

    let arrow_pat =
        CompiledPattern::compile("const $NAME = ($$$ARGS) => $BODY", Language::TypeScript).unwrap();
    let arrow_hits = find_in_source(source, Language::TypeScript, &arrow_pat, 10).unwrap();
    assert_eq!(arrow_hits.matches.len(), 2);
    assert_eq!(
        arrow_hits.matches[0]
            .captures
            .get(&mv("NAME"))
            .map(String::as_str),
        Some("add")
    );
    assert_eq!(
        arrow_hits.matches[0]
            .captures
            .get(&mv("BODY"))
            .map(String::as_str),
        Some("left + right")
    );
    assert_eq!(
        arrow_hits.matches[1]
            .captures
            .get(&mv("NAME"))
            .map(String::as_str),
        Some("run")
    );
    assert!(
        arrow_hits.matches[1]
            .captures
            .get(&mv("BODY"))
            .is_some_and(|body| body.starts_with('{') && body.ends_with('}'))
    );
}

#[test]
fn typescript_repeated_metavariable_enforces_structural_identity_and_optional_chaining_rewrite() {
    let source = r"
function invoke(ctx: any) {
    if (ctx.onReady && ctx.onReady()) {
        return true;
    }
    if (ctx.first && ctx.second()) {
        return false;
    }
    return ctx.items[0] && ctx.items[ 0 /* spaced */ ]();
}
";
    let rule = RewriteRule::compile("$A && $A()", "$A?.()", Language::TypeScript).unwrap();
    let report = rewrite_source(
        "invoke.ts",
        source,
        Language::TypeScript,
        &[rule],
        RewriteOptions::default(),
    )
    .unwrap();
    assert_eq!(report.replacements.len(), 2);
    assert!(report.rewritten.contains("if (ctx.onReady?.())"));
    assert!(report.rewritten.contains("if (ctx.first && ctx.second())"));
    assert!(report.rewritten.contains("return ctx.items[0]?.();"));
}

#[test]
fn python_print_to_logger_rewrite_ignores_hash_comments_and_triple_quoted_docstrings() {
    let source = r#"
# print("commented out")
DOC = """
print("inside docstring")
"""
RAW = r'print("single raw")'
FMT = f"print({name})"

def greet(user, prefix="hi"):
    print(prefix, user)
    if user == user:
        return len(user)
"#;

    let def_pat = CompiledPattern::compile("def $NAME($$$ARGS):", Language::Python).unwrap();
    let def_hits = find_in_source(source, Language::Python, &def_pat, 10).unwrap();
    assert_eq!(def_hits.matches.len(), 1);
    assert_eq!(
        def_hits.matches[0]
            .captures
            .get(&mv("NAME"))
            .map(String::as_str),
        Some("greet")
    );
    assert_eq!(
        def_hits.matches[0]
            .captures
            .get(&mv("ARGS"))
            .map(String::as_str),
        Some(r#"user, prefix="hi""#)
    );

    let eq_pat = CompiledPattern::compile("$A == $A", Language::Python).unwrap();
    let eq_hits = find_in_source(source, Language::Python, &eq_pat, 10).unwrap();
    assert_eq!(eq_hits.matches.len(), 1);
    assert_eq!(eq_hits.matches[0].text, "user == user");

    let rule =
        RewriteRule::compile("print($$$ARGS)", "logger.info($$$ARGS)", Language::Python).unwrap();
    let report = rewrite_source(
        "app.py",
        source,
        Language::Python,
        &[rule],
        RewriteOptions::default(),
    )
    .unwrap();
    assert_eq!(report.replacements.len(), 1);
    assert!(report.rewritten.contains("logger.info(prefix, user)"));
    assert!(report.rewritten.contains(r#"# print("commented out")"#));
    assert!(report.rewritten.contains(r#"print("inside docstring")"#));
}

#[test]
fn go_func_declaration_and_println_ignores_backtick_raw_strings_and_comments() {
    let source = r#"package main

// fmt.Println("commented")
const raw = `
fmt.Println("inside raw backtick string")
`

func serve(ctx context.Context, port int) error {
	fmt.Println("listening", port)
	return nil
}
"#;

    let func_pat =
        CompiledPattern::compile("func $NAME($$$ARGS) $RET { $$$BODY }", Language::Go).unwrap();
    let func_hits = find_in_source(source, Language::Go, &func_pat, 10).unwrap();
    assert_eq!(func_hits.matches.len(), 1);
    assert_eq!(
        func_hits.matches[0]
            .captures
            .get(&mv("NAME"))
            .map(String::as_str),
        Some("serve")
    );
    assert_eq!(
        func_hits.matches[0]
            .captures
            .get(&mv("RET"))
            .map(String::as_str),
        Some("error")
    );

    let rule =
        RewriteRule::compile("fmt.Println($$$ARGS)", "slog.Info($$$ARGS)", Language::Go).unwrap();
    let report = rewrite_source(
        "main.go",
        source,
        Language::Go,
        &[rule],
        RewriteOptions::default(),
    )
    .unwrap();
    assert_eq!(report.replacements.len(), 1);
    assert!(report.rewritten.contains(r#"slog.Info("listening", port)"#));
    assert!(
        report
            .rewritten
            .contains(r#"fmt.Println("inside raw backtick string")"#)
    );
}

#[test]
fn c_cpp_and_java_structural_matching_ignores_cpp_raw_strings_and_java_text_blocks() {
    let cpp_source = r#"
// ns::call(comment_a, comment_b);
const char* ignored = R"delim(ns::call(raw_a, raw_b);)delim";
void run() {
    ns::call(alpha, beta + 1);
}
"#;
    let cpp_rule = RewriteRule::compile(
        "ns::call($FIRST, $SECOND);",
        "ns::invoke($SECOND, $FIRST);",
        Language::Cpp,
    )
    .unwrap();
    let cpp_report = rewrite_source(
        "api.cpp",
        cpp_source,
        Language::Cpp,
        &[cpp_rule],
        RewriteOptions::default(),
    )
    .unwrap();
    assert_eq!(cpp_report.replacements.len(), 1);
    assert!(
        cpp_report
            .rewritten
            .contains("ns::invoke(beta + 1, alpha);")
    );
    assert!(
        cpp_report
            .rewritten
            .contains(r#"R"delim(ns::call(raw_a, raw_b);)delim""#)
    );

    let java_source = r#"
class Demo {
    String block = """
        System.out.println("ignored");
        """;
    void run() {
        System.out.println("live");
    }
}
"#;
    let java_pat = CompiledPattern::compile("System.out.println($MSG)", Language::Java).unwrap();
    let java_hits = find_in_source(java_source, Language::Java, &java_pat, 10).unwrap();
    assert_eq!(java_hits.matches.len(), 1);
    assert_eq!(
        java_hits.matches[0]
            .captures
            .get(&mv("MSG"))
            .map(String::as_str),
        Some(r#""live""#)
    );
}

#[test]
fn json_and_toml_structural_matching_and_rewriting() {
    let json_source = r#"{
  "name": "oms-demo",
  "version": "1.0.0",
  "deps": { "core": "0.1.0" }
}
"#;
    let json_rule = RewriteRule::compile(
        r#""version": $VAL"#,
        r#""version": "2.0.0""#,
        Language::Json,
    )
    .unwrap();
    let json_report = rewrite_source(
        "package.json",
        json_source,
        Language::Json,
        &[json_rule],
        RewriteOptions::default(),
    )
    .unwrap();
    assert_eq!(json_report.replacements.len(), 1);
    assert!(json_report.rewritten.contains(r#""version": "2.0.0""#));
    assert!(json_report.rewritten.contains(r#""name": "oms-demo""#));

    let toml_source = r#"# version = "0.0.0"
note = 'version = "0.0.0"'
[package]
name = "oms-demo"
version = "0.1.0"
edition = "2021"
"#;
    let toml_rule =
        RewriteRule::compile("version = $VAL", r#"version = "0.2.0""#, Language::Toml).unwrap();
    let toml_report = rewrite_source(
        "Cargo.toml",
        toml_source,
        Language::Toml,
        &[toml_rule],
        RewriteOptions::default(),
    )
    .unwrap();
    assert_eq!(toml_report.replacements.len(), 1);
    assert!(toml_report.rewritten.contains(r#"version = "0.2.0""#));
    assert!(toml_report.rewritten.contains(r#"# version = "0.0.0""#));
    assert!(
        toml_report
            .rewritten
            .contains(r#"note = 'version = "0.0.0"'"#)
    );
}

#[test]
fn argument_swap_rewrite_preserves_nested_commas_and_deletes_with_empty_template() {
    let source = r#"
assertEqual(compute(1, 2), expected[0] + delta);
assertEqual(only_one);
assertEqual(a, b, c);
console.log("debug", 123);
"#;
    let swap_rule = RewriteRule::compile(
        "assertEqual($A, $B)",
        "assertEqual($B, $A)",
        Language::TypeScript,
    )
    .unwrap();
    let delete_rule =
        RewriteRule::compile("console.log($$$ARGS);", "", Language::TypeScript).unwrap();

    let report = rewrite_source(
        "spec.ts",
        source,
        Language::TypeScript,
        &[swap_rule, delete_rule],
        RewriteOptions::default(),
    )
    .unwrap();
    assert_eq!(report.replacements.len(), 2);
    assert!(
        report
            .rewritten
            .contains("assertEqual(expected[0] + delta, compute(1, 2));")
    );
    assert!(report.rewritten.contains("assertEqual(only_one);"));
    assert!(report.rewritten.contains("assertEqual(a, b, c);"));
    assert!(!report.rewritten.contains("console.log"));

    let diff = unified_diff("spec.ts", source, &report.rewritten);
    assert!(diff.contains("--- a/spec.ts"));
    assert!(diff.contains("+++ b/spec.ts"));
    assert!(diff.contains("-assertEqual(compute(1, 2), expected[0] + delta);"));
    assert!(diff.contains("+assertEqual(expected[0] + delta, compute(1, 2));"));
}

#[test]
fn wildcard_metavariables_match_without_binding_captures() {
    let source = r#"
logger.info();
logger.warn("disk", 90);
"#;
    let pat = CompiledPattern::compile("logger.$_($$$)", Language::TypeScript).unwrap();
    let report = find_in_source(source, Language::TypeScript, &pat, 10).unwrap();
    assert_eq!(report.matches.len(), 2);
    assert!(report.matches[0].captures.is_empty());
    assert!(report.matches[1].captures.is_empty());
}

#[test]
fn invalid_patterns_and_unbound_template_metavariables_fail_closed() {
    let bad_patterns = [
        "",
        "   ",
        "$ONLY",
        "$$$",
        "$$$ONLY",
        "foo($$ARGS)",
        "prefix$VAR()",
        "foo($VARlower)",
        "foo($X, $$$X)",
        "foo($A",
    ];
    for pat in bad_patterns {
        assert!(
            CompiledPattern::compile(pat, Language::Rust).is_err(),
            "expected invalid pattern `{pat}` to be rejected"
        );
    }

    let oversized = "a".repeat(MAX_PATTERN_BYTES + 1);
    assert!(CompiledPattern::compile(&oversized, Language::Rust).is_err());

    // Unbound captures and anonymous wildcards in replacement templates must fail closed.
    assert!(matches!(
        RewriteRule::compile("foo($A)", "bar($B)", Language::Rust),
        Err(AstError::InvalidTemplate { .. })
    ));
    assert!(matches!(
        RewriteRule::compile("foo($A)", "bar($$$A)", Language::Rust),
        Err(AstError::InvalidTemplate { .. })
    ));
    assert!(matches!(
        RewriteRule::compile("foo($_)", "bar($_)", Language::Rust),
        Err(AstError::InvalidTemplate { .. })
    ));
    assert!(matches!(
        RewriteRule::compile("foo($$$)", "bar($$$)", Language::Rust),
        Err(AstError::InvalidTemplate { .. })
    ));
}

#[test]
fn overlapping_rewrites_fail_closed_unless_skip_overlaps_enabled() {
    let source = "let v = wrap(wrap(1));\n";
    let rule = RewriteRule::compile("wrap($X)", "boxed($X)", Language::Rust).unwrap();

    let strict = rewrite_source(
        "nested.rs",
        source,
        Language::Rust,
        std::slice::from_ref(&rule),
        RewriteOptions {
            skip_overlaps: false,
            ..RewriteOptions::default()
        },
    );
    assert!(matches!(strict, Err(AstError::OverlappingEdits { .. })));

    let skipped = rewrite_source(
        "nested.rs",
        source,
        Language::Rust,
        &[rule],
        RewriteOptions {
            skip_overlaps: true,
            ..RewriteOptions::default()
        },
    )
    .unwrap();
    assert_eq!(skipped.replacements.len(), 1);
    assert_eq!(skipped.rewritten, "let v = boxed(wrap(1));\n");
}

#[test]
fn nesting_depth_and_match_limits_are_enforced_fail_closed() {
    let depth = MAX_NESTING_DEPTH + 4;
    let deeply_nested = format!("{}1{}", "(".repeat(depth), ")".repeat(depth));
    let pat = CompiledPattern::compile("foo($X)", Language::Rust).unwrap();
    let err = find_in_source(&deeply_nested, Language::Rust, &pat, 10).unwrap_err();
    assert!(matches!(err, AstError::LimitExceeded { .. }));

    let repeated = "foo(1); foo(2); foo(3); foo(4); foo(5);\n";
    let capped = find_in_source(repeated, Language::Rust, &pat, 2).unwrap();
    assert_eq!(capped.matches.len(), 2);
    assert!(capped.limit_reached);
}

#[test]
fn comparison_operators_with_spaces_are_not_confused_with_generic_angle_brackets() {
    let source = "check(a < b, c > d);\n";
    let pat = CompiledPattern::compile("check($LEFT, $RIGHT)", Language::Rust).unwrap();
    let report = find_in_source(source, Language::Rust, &pat, 10).unwrap();
    assert_eq!(report.matches.len(), 1);
    assert_eq!(
        report.matches[0]
            .captures
            .get(&mv("LEFT"))
            .map(String::as_str),
        Some("a < b")
    );
    assert_eq!(
        report.matches[0]
            .captures
            .get(&mv("RIGHT"))
            .map(String::as_str),
        Some("c > d")
    );
}
