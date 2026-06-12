use std::{fs, path::PathBuf};

const UPSTREAM_PROVIDER_PROTO: &str =
    "../../vendor/mev-commit/p2p/rpc/providerapi/v1/providerapi.proto";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed={UPSTREAM_PROVIDER_PROTO}");
    println!("cargo:rerun-if-changed=build.rs");

    let upstream = fs::read_to_string(UPSTREAM_PROVIDER_PROTO).map_err(|e| {
        format!(
            "failed to read {UPSTREAM_PROVIDER_PROTO}: {e}. \
                 Did you run `git submodule update --init --recursive`?"
        )
    })?;

    let stripped = strip_annotations(&upstream);

    let out_dir = PathBuf::from(std::env::var("OUT_DIR")?);
    let proto_root = out_dir.join("proto");
    let proto_dir = proto_root.join("providerapi").join("v1");
    fs::create_dir_all(&proto_dir)?;
    let proto_path = proto_dir.join("providerapi.proto");
    fs::write(&proto_path, &stripped)?;

    tonic_build::configure()
        .build_server(false)
        .compile_protos(&[proto_path.as_path()], &[proto_root.as_path()])?;

    Ok(())
}

/// Strip buf/openapi/google-api annotations from a `.proto` so it can be
/// compiled by `tonic-build` without requiring the upstream buf-managed
/// dependency tree.
///
/// The annotations are only used for openapi docs and HTTP gateway codegen —
/// neither of which we need on the Rust gRPC client side. Service/method/
/// message/enum/field shapes are preserved verbatim.
///
/// Strips:
///   1. `import "buf/..."`, `import "google/api/..."`,
///      `import "protoc-gen-openapiv2/..."` lines
///   2. `option (qualified.name) = ...;` statements (file/message/method scope)
///   3. Field-option `[ ... ]` blocks that contain any `(qualified.name)` token
fn strip_annotations(src: &str) -> String {
    let no_imports: String = src
        .lines()
        .filter(|line| {
            let t = line.trim_start();
            !(t.starts_with(r#"import "buf/"#)
                || t.starts_with(r#"import "google/api/"#)
                || t.starts_with(r#"import "protoc-gen-openapiv2/"#))
        })
        .collect::<Vec<_>>()
        .join("\n");

    strip_extension_blocks(&no_imports)
}

/// Char-level state machine. Walks `src`, tracks string/comment context so
/// braces/brackets inside literals don't confuse counting, and removes:
///   - `option (` ... `;` statements
///   - `[ ... ]` field-option blocks that contain a `(` token
fn strip_extension_blocks(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        // Pass through line comments
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(bytes[i] as char);
                i += 1;
            }
            continue;
        }
        // Pass through block comments
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push_str("/*");
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                out.push(bytes[i] as char);
                i += 1;
            }
            if i + 1 < bytes.len() {
                out.push_str("*/");
                i += 2;
            }
            continue;
        }
        // Pass through string literals
        if bytes[i] == b'"' {
            out.push('"');
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i] as char);
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                out.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() {
                out.push('"');
                i += 1;
            }
            continue;
        }

        // `option (` — strip the whole statement up to and including the
        // terminating `;`. Track brace nesting so embedded `{...}` is handled.
        if starts_with_token_option_paren(bytes, i) {
            i = skip_option_statement(bytes, i);
            continue;
        }

        // `[` — peek to see if this bracket block contains any `(`. If so,
        // strip the whole `[...]`. Otherwise emit as-is.
        if bytes[i] == b'[' && bracket_block_has_extension(bytes, i) {
            i = skip_bracket_block(bytes, i);
            continue;
        }

        out.push(bytes[i] as char);
        i += 1;
    }
    // Clean up empty-line runs created by stripping
    collapse_blank_lines(&out)
}

fn starts_with_token_option_paren(bytes: &[u8], i: usize) -> bool {
    if i + 7 > bytes.len() {
        return false;
    }
    if &bytes[i..i + 6] != b"option" {
        return false;
    }
    if i > 0 {
        let prev = bytes[i - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' {
            return false;
        }
    }
    let mut j = i + 6;
    while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
        j += 1;
    }
    j < bytes.len() && bytes[j] == b'('
}

/// Returns the index after the terminating `;` of an `option (...) = ...;`
/// statement starting at `i`.
fn skip_option_statement(bytes: &[u8], mut i: usize) -> usize {
    let mut brace_depth: i32 = 0;
    let mut in_string = false;
    while i < bytes.len() {
        let c = bytes[i];
        if in_string {
            if c == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if c == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' => in_string = true,
            b'{' => brace_depth += 1,
            b'}' => brace_depth -= 1,
            b';' if brace_depth == 0 => return i + 1,
            _ => {}
        }
        i += 1;
    }
    i
}

/// Returns true if the `[...]` block starting at `i` (where `bytes[i] == '['`)
/// contains an extension-option reference (`(` before the matching `]`).
fn bracket_block_has_extension(bytes: &[u8], i: usize) -> bool {
    let mut depth: i32 = 0;
    let mut j = i;
    let mut in_string = false;
    let mut saw_paren = false;
    while j < bytes.len() {
        let c = bytes[j];
        if in_string {
            if c == b'\\' && j + 1 < bytes.len() {
                j += 2;
                continue;
            }
            if c == b'"' {
                in_string = false;
            }
            j += 1;
            continue;
        }
        match c {
            b'"' => in_string = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return saw_paren;
                }
            }
            b'(' if depth == 1 => saw_paren = true,
            _ => {}
        }
        j += 1;
    }
    saw_paren
}

/// Returns the index after the matching `]` of a `[...]` block starting at `i`.
fn skip_bracket_block(bytes: &[u8], mut i: usize) -> usize {
    let mut depth: i32 = 0;
    let mut in_string = false;
    while i < bytes.len() {
        let c = bytes[i];
        if in_string {
            if c == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if c == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' => in_string = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    i
}

fn collapse_blank_lines(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut blank_run = 0;
    for line in src.lines() {
        if line.trim().is_empty() {
            blank_run += 1;
            if blank_run <= 1 {
                out.push('\n');
            }
        } else {
            blank_run = 0;
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}
