//! Prepares the scripts and style sheets that the gateway carries: without the
//! comments that have lines of their own, without indentation and empty lines.
//! What is left keeps its lines, so nothing depends on how a browser would join
//! them. The page document stays as it is.
//!
//! This needs the standard library only: `frontend/tests/assets.test.js`
//! compiles it alone and compares its results with the sources.

use std::error::Error;
use std::path::Path;
use std::{env, fs};

const FILES: [&str; 7] = [
    "common/i18n.js",
    "sandbox/nav.js",
    "sandbox/shim.js",
    "shell/shell.css",
    "shell/shell.js",
    "themes/luci-rs-compat.css",
    "themes/tokens.css",
];

fn main() -> Result<(), Box<dyn Error>> {
    let frontend = Path::new(&env::var("CARGO_MANIFEST_DIR")?).join("../../frontend");
    let out = env::var("OUT_DIR")?;
    println!("cargo:rerun-if-changed=build.rs");
    for file in FILES {
        let path = frontend.join(file);
        println!("cargo:rerun-if-changed={}", path.display());
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let stripped = strip(&text, file.ends_with(".js")).map_err(|at| {
            let line = text[..at].matches('\n').count() + 1;
            format!("{}:{line}: this has no end", path.display())
        })?;
        let target = Path::new(&out).join(file);
        fs::create_dir_all(target.parent().unwrap_or(&target))?;
        fs::write(target, stripped)?;
    }
    Ok(())
}

/// Fails with the place of a string, a comment or a regular expression that
/// does not end, which is also what most misunderstandings lead to.
fn strip(text: &str, script: bool) -> Result<String, usize> {
    let mut out = String::with_capacity(text.len());
    // Where the last token that is not a comment ends in `out`.
    let mut code = 0;
    // The open braces within each `${` of a template that is not closed yet.
    let mut templates: Vec<usize> = Vec::new();
    let mut new_line = true;
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        if new_line {
            let line = rest.trim_start();
            at += rest.len() - line.len();
            if script && line.starts_with("//") {
                at += line.find('\n').unwrap_or(line.len());
                continue;
            }
            if line.starts_with("/*") {
                let end = comment(line).ok_or(at)?;
                let after = line[end..].split('\n').next().unwrap_or("");
                if after.trim().is_empty() {
                    at += end + after.len();
                    continue;
                }
            }
            new_line = false;
            continue;
        }
        let Some(first) = rest.chars().next() else {
            break;
        };
        let mut is_comment = false;
        let length = match first {
            '\n' => {
                new_line = true;
                1
            }
            '"' | '\'' => string(rest, first).ok_or(at)?,
            '/' if rest.starts_with("/*") => {
                is_comment = true;
                comment(rest).ok_or(at)?
            }
            '/' if script && rest.starts_with("//") => {
                is_comment = true;
                rest.find('\n').unwrap_or(rest.len())
            }
            '/' if script && regex_may_follow(&out[..code]) => regex(rest).ok_or(at)?,
            '`' if script => template(rest, &mut templates).ok_or(at)?,
            '{' => {
                if let Some(open) = templates.last_mut() {
                    *open += 1;
                }
                1
            }
            '}' => match templates.last_mut() {
                Some(0) => {
                    templates.pop();
                    template(rest, &mut templates).ok_or(at)?
                }
                Some(open) => {
                    *open -= 1;
                    1
                }
                None => 1,
            },
            other => other.len_utf8(),
        };
        out.push_str(&rest[..length]);
        if !is_comment && !first.is_whitespace() {
            code = out.len();
        }
        at += length;
    }
    if templates.is_empty() {
        Ok(out)
    } else {
        Err(text.len())
    }
}

/// The length of a comment. The star of its opening does not close it.
fn comment(text: &str) -> Option<usize> {
    text[2..].find("*/").map(|at| at + 4)
}

/// The length of a string. It may go on in the next line after a backslash.
fn string(text: &str, quote: char) -> Option<usize> {
    let mut chars = text.char_indices().skip(1);
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next()?;
            }
            '\n' => return None,
            c if c == quote => return Some(at + 1),
            _ => {}
        }
    }
    None
}

/// The length of the text of a template, from the backtick or the brace that
/// begins it to the backtick or the `${` that ends it. The latter is noted.
fn template(text: &str, templates: &mut Vec<usize>) -> Option<usize> {
    let mut chars = text.char_indices().skip(1);
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next()?;
            }
            '`' => return Some(at + 1),
            '$' if text[at..].starts_with("${") => {
                templates.push(0);
                return Some(at + 2);
            }
            _ => {}
        }
    }
    None
}

fn regex(text: &str) -> Option<usize> {
    let mut chars = text.char_indices().skip(1);
    let mut class = false;
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next()?;
            }
            '\n' => return None,
            '[' => class = true,
            ']' => class = false,
            '/' if !class => return Some(at + 1),
            _ => {}
        }
    }
    None
}

/// Whether a slash after this code begins a regular expression. Otherwise it
/// divides, which it does after a value: a name, a number, a string, a bracket.
/// That is wrong for an expression after `if (…)` or a block. The build stops
/// there in most cases; the expression can go into a constant.
fn regex_may_follow(code: &str) -> bool {
    let is_name = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    let word = &code[code.trim_end_matches(is_name).len()..];
    match word {
        "" => {
            !code.ends_with([')', ']', '}', '"', '\'', '`'])
                && !code.ends_with("++")
                && !code.ends_with("--")
        }
        "return" | "typeof" | "case" | "in" | "of" | "delete" | "void" | "throw" | "new"
        | "else" | "do" | "instanceof" | "yield" | "await" => true,
        _ => false,
    }
}
