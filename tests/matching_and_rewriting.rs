//! Behavior-named unit & structural engine tests covering Rust, TypeScript/JS, Python, Go,
//! C/C++/Java, JSON/TOML, metavariable captures, identity constraints, rewrites, overlaps,
//! and explicit resource bounds (`CS-37`, `CS-53`, `CS-84`).

use std::collections::BTreeMap;

use oms_sdk::SdkError;
use oms_tool_ast::{
    AstError, CompiledPattern, GlobFilterSet, Language, MAX_AST_FILE_BYTES,
    MAX_MATERIALIZED_MATCH_BYTES, MAX_NESTING_DEPTH, MAX_PATTERN_BYTES, MAX_REPLACEMENT_BYTES,
    MetaVarName, ReplacementTemplate, RewriteOptions, RewriteRule, find_in_source,
    parse_source_tree, rewrite_source, unified_diff,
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

#[test]
fn replacement_template_and_rewrite_enforce_output_byte_bounds_against_amplification() {
    let pat = CompiledPattern::compile("fn wrap() { $$$BODY }", Language::Rust).unwrap();
    let repeated_template = "$$$BODY".repeat(1_000);
    assert!(repeated_template.len() <= MAX_PATTERN_BYTES);
    let template = ReplacementTemplate::compile(&repeated_template, &pat).unwrap();

    let mut captures = BTreeMap::new();
    captures.insert(mv("BODY"), "let x = 1;\n".repeat(1_000));
    let render_err = template.render(&captures).unwrap_err();
    assert!(matches!(render_err, AstError::LimitExceeded { .. }));

    // Custom tight bound rejects before allocating even for modest outputs.
    let bounded_err = template.render_bounded(&captures, 128).unwrap_err();
    assert!(matches!(bounded_err, AstError::LimitExceeded { .. }));
    assert_eq!(MAX_REPLACEMENT_BYTES, MAX_AST_FILE_BYTES);

    // Rewritten file size growth exceeding `max_output_bytes` fails closed in `rewrite_source`.
    let source = "fn run() { x(); x(); x(); x(); }\n";
    let expanding_out = format!("call(\"{}\")", "a".repeat(256));
    let rule = RewriteRule::compile("x()", &expanding_out, Language::Rust).unwrap();
    let rewrite_err = rewrite_source(
        "grow.rs",
        source,
        Language::Rust,
        &[rule],
        RewriteOptions {
            max_output_bytes: 512,
            ..RewriteOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(rewrite_err, AstError::LimitExceeded { .. }));
}

#[test]
fn repeated_metavariable_respects_leading_and_trailing_expression_boundaries() {
    let rust_source = r"
fn checks(a: i32, b: i32, arr: &[i32], s: &str, opt: Option<i32>) -> Option<bool> {
    let f1 = a == a + 1;
    let f2 = a == a.len();
    let f3 = a == a[0];
    let f4 = a == a();
    let f5 = 1 + a == a;
    let f6 = 2 * a == a;
    let f7 = !a == a;
    let f8 = -a == a;
    let f9 = opt == opt?;
    let f10 = arr.len() == arr.len().saturating_add(1);
    let t1 = if a == a { true } else { false };
    let t2 = a == a && b == b;
    let t3 = a + 1 == a + 1;
    let t4 = s.len() == s.len();
    let t5 = match a { v if v == v => 1, _ => 0 };
    Some(f1 || f2 || f3 || f4 || f5 || f6 || f7 || f8 || f9 || f10 || t1 || t2 || t3 || t4 || t5 > 0)
}
";
    let rule = RewriteRule::compile("$A == $A", "true", Language::Rust).unwrap();
    let report = rewrite_source(
        "checks.rs",
        rust_source,
        Language::Rust,
        &[rule],
        RewriteOptions::default(),
    )
    .unwrap();

    // Every false-positive expression must remain completely intact!
    assert!(report.rewritten.contains("let f1 = a == a + 1;"));
    assert!(report.rewritten.contains("let f2 = a == a.len();"));
    assert!(report.rewritten.contains("let f3 = a == a[0];"));
    assert!(report.rewritten.contains("let f4 = a == a();"));
    assert!(report.rewritten.contains("let f5 = 1 + a == a;"));
    assert!(report.rewritten.contains("let f6 = 2 * a == a;"));
    assert!(report.rewritten.contains("let f7 = !a == a;"));
    assert!(report.rewritten.contains("let f8 = -a == a;"));
    assert!(report.rewritten.contains("let f9 = opt == opt?;"));
    assert!(
        report
            .rewritten
            .contains("let f10 = arr.len() == arr.len().saturating_add(1);")
    );

    // Every true self-comparison must be rewritten cleanly!
    assert!(
        report
            .rewritten
            .contains("let t1 = if true { true } else { false };")
    );
    assert!(report.rewritten.contains("let t2 = true && true;"));
    assert!(report.rewritten.contains("let t3 = true;"));
    assert!(report.rewritten.contains("let t4 = true;"));
    assert!(
        report
            .rewritten
            .contains("let t5 = match a { v if true => 1, _ => 0 };")
    );
    assert_eq!(report.replacements.len(), 6);

    // Non-Rust ternary condition (`a == a ? 1 : 2`) must still match cleanly.
    let ts_rule = RewriteRule::compile("$A == $A", "true", Language::TypeScript).unwrap();
    let ts_report = rewrite_source(
        "ternary.ts",
        "const r = a == a ? 1 : 2;\nconst bad = a == a + 1 ? 1 : 2;\n",
        Language::TypeScript,
        &[ts_rule],
        RewriteOptions::default(),
    )
    .unwrap();
    assert_eq!(
        ts_report.rewritten,
        "const r = true ? 1 : 2;\nconst bad = a == a + 1 ? 1 : 2;\n"
    );
}

#[test]
fn rust_turbofish_postfix_receiver_captures_full_chain_without_corrupting_rewrite() {
    let source = r"
fn parse_values(x: &str, a: i32, b: i32, c: i32) -> Result<i32, Error> {
    let n = x.parse::<i32>().unwrap();
    let v = x.parse::<Vec<i32>>().unwrap();
    let first = Vec::<i32>::new().first().unwrap();
    let chained = x.parse::<i32>()?.unwrap();
    let combined = opt.and(other).unwrap();
    if a > (b + c).unwrap() {
        return Ok(n + first + chained + combined + v.len() as i32);
    }
    Ok(0)
}
";
    let rule = RewriteRule::compile("$OBJ.unwrap()", "expect_ok($OBJ)", Language::Rust).unwrap();
    let report = rewrite_source(
        "turbofish.rs",
        source,
        Language::Rust,
        &[rule],
        RewriteOptions::default(),
    )
    .unwrap();

    assert_eq!(report.replacements.len(), 6);
    assert!(
        report
            .rewritten
            .contains("let n = expect_ok(x.parse::<i32>());")
    );
    assert!(
        report
            .rewritten
            .contains("let v = expect_ok(x.parse::<Vec<i32>>());")
    );
    assert!(
        report
            .rewritten
            .contains("let first = expect_ok(Vec::<i32>::new().first());")
    );
    assert!(
        report
            .rewritten
            .contains("let chained = expect_ok(x.parse::<i32>()?);")
    );
    assert!(
        report
            .rewritten
            .contains("let combined = expect_ok(opt.and(other));")
    );
    assert!(report.rewritten.contains("if a > expect_ok((b + c)) {"));
    assert!(
        !report.rewritten.contains("expect_ok(())"),
        "turbofish receiver must never degrade into `expect_ok(())`"
    );
}

#[test]
fn matcher_step_budget_exhaustion_reports_limit_and_aborts_rewrite_fail_closed() {
    // 180 repetitions of `x` with 4 variadic wildcards before an absent anchor exhausts
    // `MAX_MATCH_STEPS_PER_FILE` (200,000) in a few milliseconds.
    let source = format!("fn f() {{ {}; }}\n", "x ".repeat(180));
    let pat =
        CompiledPattern::compile("$$$A x $$$B x $$$C x $$$D never_here", Language::Rust).unwrap();
    let search_report = find_in_source(&source, Language::Rust, &pat, 50).unwrap();
    assert!(search_report.steps_exhausted);
    assert!(search_report.limit_reached);
    assert!(
        search_report
            .warnings
            .iter()
            .any(|warn| warn.contains("matcher step budget")),
        "expected step-budget warning, got {:?}",
        search_report.warnings
    );

    let rule = RewriteRule::compile(
        "$$$A x $$$B x $$$C x $$$D never_here",
        "replaced",
        Language::Rust,
    )
    .unwrap();
    let rewrite_err = rewrite_source(
        "budget.rs",
        &source,
        Language::Rust,
        &[rule],
        RewriteOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(rewrite_err, AstError::LimitExceeded { .. }));
}

#[test]
fn a_multi_line_replacement_gets_the_line_ending_of_its_file() {
    let rule = RewriteRule::compile(
        "old($ARG)",
        "first($ARG);\n    second($ARG)",
        Language::Rust,
    )
    .unwrap();
    let source = "fn run() {\n    old(1);\n}\n";
    let expected = "fn run() {\n    first(1);\n    second(1);\n}\n";
    for line_ending in ["\n", "\r\n"] {
        let report = rewrite_source(
            "demo.rs",
            &source.replace('\n', line_ending),
            Language::Rust,
            std::slice::from_ref(&rule),
            RewriteOptions::default(),
        )
        .unwrap();
        assert_eq!(report.rewritten, expected.replace('\n', line_ending));
    }
}

#[test]
fn unified_diff_omits_phantom_trailing_blank_line_for_newline_terminated_files() {
    let old_lf = "line1\nold();\nline3\n";
    let new_lf = "line1\nnew();\nline3\n";
    let diff = unified_diff("demo.rs", old_lf, new_lf);
    assert_eq!(
        diff,
        "--- a/demo.rs\n+++ b/demo.rs\n@@ -1,3 +1,3 @@\n line1\n-old();\n+new();\n line3\n"
    );

    let old_crlf = "line1\r\nold();\r\nline3\r\n";
    let new_crlf = "line1\r\nnew();\r\nline3\r\n";
    let crlf_diff = unified_diff("demo.rs", old_crlf, new_crlf);
    assert_eq!(crlf_diff, diff);
}

#[test]
fn cpp_digit_separators_and_same_line_jsx_closing_tags_lex_without_parse_errors() {
    let cpp_source = r"
int compute() {
    int thousand = 1'000'000;
    int hex = 0xFF'AA'01;
    int bin = 0b1010'0101;
    double flt = 3.14'15e+1'0;
    return old_call(1'000) + thousand + hex + bin + static_cast<int>(flt);
}
";
    let cpp_tree = parse_source_tree(cpp_source, Language::Cpp).unwrap();
    assert!(
        !cpp_tree.has_errors(),
        "C++14 digit separators must not produce lex errors: {:?}",
        cpp_tree.diagnostics
    );
    let cpp_rule = RewriteRule::compile("old_call($VAL)", "new_call($VAL)", Language::Cpp).unwrap();
    let cpp_report = rewrite_source(
        "math.cpp",
        cpp_source,
        Language::Cpp,
        &[cpp_rule],
        RewriteOptions {
            fail_on_parse_error: true,
            ..RewriteOptions::default()
        },
    )
    .unwrap();
    assert_eq!(cpp_report.replacements.len(), 1);
    assert!(cpp_report.rewritten.contains("new_call(1'000)"));

    let tsx_source = r"
export function View() {
    const pattern = /foo(bar\/baz/gi;
    const frag = <>hello</><>world</>;
    return <div></div><span></span>;
}
";
    let tsx_tree = parse_source_tree(tsx_source, Language::TypeScript).unwrap();
    assert!(
        !tsx_tree.has_errors(),
        "same-line JSX tags and regex literals must parse cleanly: {:?}",
        tsx_tree.diagnostics
    );
    let span_pat = CompiledPattern::compile("<span></span>", Language::TypeScript).unwrap();
    let span_hits = find_in_source(tsx_source, Language::TypeScript, &span_pat, 10).unwrap();
    assert_eq!(span_hits.matches.len(), 1);
    assert_eq!(span_hits.matches[0].text, "<span></span>");

    let div_pat = CompiledPattern::compile("<div></div>", Language::TypeScript).unwrap();
    let div_hits = find_in_source(tsx_source, Language::TypeScript, &div_pat, 10).unwrap();
    assert_eq!(div_hits.matches.len(), 1);
    assert_eq!(div_hits.matches[0].text, "<div></div>");
}

#[test]
fn nested_large_braces_exceed_materialized_match_budget_fail_closed() {
    let payload = "a".repeat(1_800_000);
    let nested_source = format!(
        "{}\"{payload}\"{}",
        "{".repeat(MAX_NESTING_DEPTH),
        "}".repeat(MAX_NESTING_DEPTH)
    );
    assert!(nested_source.len() < MAX_AST_FILE_BYTES);
    assert_eq!(MAX_MATERIALIZED_MATCH_BYTES, MAX_AST_FILE_BYTES * 4);

    // Named variadic capture would amplify 256 nested matches to ~900 MiB if unbounded.
    let capture_pat = CompiledPattern::compile("{ $$$BODY }", Language::Rust).unwrap();
    let capture_err = find_in_source(
        &nested_source,
        Language::Rust,
        &capture_pat,
        MAX_NESTING_DEPTH,
    )
    .unwrap_err();
    assert!(
        matches!(
            &capture_err,
            AstError::LimitExceeded { reason } if reason.contains("materialized match and capture bytes")
        ),
        "expected materialized byte budget LimitExceeded, got {capture_err:?}"
    );

    // Anonymous wildcard without captures still amplifies matched texts and must fail closed.
    let anon_pat = CompiledPattern::compile("{ $$$ }", Language::Rust).unwrap();
    let anon_err =
        find_in_source(&nested_source, Language::Rust, &anon_pat, MAX_NESTING_DEPTH).unwrap_err();
    assert!(matches!(anon_err, AstError::LimitExceeded { .. }));

    // `rewrite_source` enforces the same materialized match budget before allocating replacements.
    let rule = RewriteRule::compile("{ $$$BODY }", "{ /* replaced */ }", Language::Rust).unwrap();
    let rewrite_err = rewrite_source(
        "nested.rs",
        &nested_source,
        Language::Rust,
        &[rule],
        RewriteOptions::default(),
    )
    .unwrap_err();
    assert!(
        matches!(
            &rewrite_err,
            AstError::LimitExceeded { reason } if reason.contains("materialized match and capture bytes")
        ),
        "expected rewrite_source materialized budget LimitExceeded, got {rewrite_err:?}"
    );

    // Custom tight `max_output_bytes` also bounds materialized match bytes inside `rewrite_source`.
    let medium_payload = "b".repeat(2_048);
    let medium_nested = format!("{}\"{medium_payload}\"{}", "{".repeat(10), "}".repeat(10));
    let medium_rule = RewriteRule::compile("{ $$$BODY }", "{}", Language::Rust).unwrap();
    let tight_err = rewrite_source(
        "tight.rs",
        &medium_nested,
        Language::Rust,
        &[medium_rule],
        RewriteOptions {
            max_output_bytes: 1_024,
            ..RewriteOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(tight_err, AstError::LimitExceeded { .. }));

    // Legitimate nested code comfortably within the byte budget continues to match cleanly.
    let small_nested = "{{{ let v = 1; }}}";
    let small_report = find_in_source(small_nested, Language::Rust, &capture_pat, 10).unwrap();
    assert_eq!(small_report.matches.len(), 3);
}

#[test]
fn exclusions_match_wildcard_ancestors_but_directory_rules_spare_files() {
    let filter = GlobFilterSet::parse(
        Some("!**/generated;!node_modules/;!**/cache/;!/root/"),
        Some(&["src/*/vendor".to_owned()]),
    )
    .unwrap();
    for path in [
        "src/generated/api.rs",
        "generated/sub/a.rs",
        "src/lib/vendor/a.rs",
        "src/node_modules/index.ts",
        "src/cache/a.rs",
        "root/a.rs",
    ] {
        assert!(!filter.matches(path), "{path}");
    }
    for path in [
        "src/generated.rs",
        "src/lib/a.rs",
        "src/node_modules",
        "src/cache",
        "src/root/a.rs",
    ] {
        assert!(filter.matches(path), "{path}");
    }
}

#[test]
fn exclusions_reject_invalid_ranges_and_excessive_state_counts() {
    for pattern in ["[z-a]*.rs".to_owned(), "*a".repeat(1700)] {
        assert!(matches!(
            GlobFilterSet::parse(None, Some(std::slice::from_ref(&pattern))),
            Err(SdkError::InvalidArgument(_))
        ));
        assert!(matches!(
            GlobFilterSet::parse(Some(&format!("!{pattern}")), None),
            Err(SdkError::InvalidArgument(_))
        ));
    }
    assert!(GlobFilterSet::parse(Some("![a-z]*.rs"), None).is_ok());
}

#[test]
fn slash_only_glob_patterns_are_rejected_fail_closed() {
    for invalid_inline in [
        "/", "///", "./", "././", ".//", "!/", "!///", "!./", "*.rs;!/", "*.rs;/",
    ] {
        let err = GlobFilterSet::parse(Some(invalid_inline), None).unwrap_err();
        assert!(
            matches!(err, SdkError::InvalidArgument(_)),
            "expected InvalidArgument for inline glob `{invalid_inline}`, got {err:?}"
        );
    }

    for invalid_exclude in ["/", "///", "./", "././", "!/", "!./"] {
        let excludes = vec![invalid_exclude.to_owned()];
        let err = GlobFilterSet::parse(None, Some(&excludes)).unwrap_err();
        assert!(
            matches!(err, SdkError::InvalidArgument(_)),
            "expected InvalidArgument for exclude glob `{invalid_exclude}`, got {err:?}"
        );
    }

    // Valid anchored and relative patterns continue to parse and filter normally.
    let valid = GlobFilterSet::parse(
        Some("./src/**/*.rs;!/target/"),
        Some(&["/generated/".to_owned()]),
    )
    .unwrap();
    assert!(valid.matches("src/lib.rs"));
    assert!(!valid.matches("target/debug/lib.rs"));
    assert!(!valid.matches("generated/code.rs"));
}
