//! Command-line word splitting for UCI-configured custom commands.
//!
//! The stock `luci-app-commands` controller splits `luci.@command[].command`
//! and the operator-supplied arguments into words and then hands a re-quoted
//! string to a shell. The broker never runs a shell: it splits with the same
//! quoting rules and executes the resulting argument vector directly, so no
//! character has a special meaning beyond quoting.

/// Splits `input` into arguments.
///
/// - Unquoted whitespace separates arguments.
/// - `'…'`, `"…"` and `` `…` `` group characters into one argument; the quote
///   characters themselves are removed. Inside single quotes everything is
///   literal.
/// - Outside quotes a backslash makes the next character literal. Inside
///   double quotes or backticks it does so only before `"`, `\`, `$` and
///   `` ` ``; otherwise the backslash is kept.
/// - Nothing is expanded: `$VAR`, `$(…)`, globs, `;`, `|`, `&`, `<`, `>` are
///   plain characters of an argument.
/// - An unterminated quote extends to the end of the input; a trailing lone
///   backslash is dropped.
pub fn split_command_line(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars();

    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    current.push(c);
                }
            }
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' {
                    match chars.next() {
                        Some(next) if matches!(next, '"' | '\\' | '$' | '`') => current.push(next),
                        Some(next) => {
                            current.push('\\');
                            current.push(next);
                        }
                        None => {}
                    }
                } else {
                    current.push(c);
                }
            }
            None => {
                if c.is_ascii_whitespace() || c == '\u{b}' {
                    if in_token {
                        args.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                } else if matches!(c, '\'' | '"' | '`') {
                    quote = Some(c);
                    in_token = true;
                } else if c == '\\' {
                    in_token = true;
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                } else {
                    current.push(c);
                    in_token = true;
                }
            }
        }
    }
    if in_token {
        args.push(current);
    }
    args
}

/// Returns `true` for a word that the stock controller would hand to the
/// shell as a pipe operator (`|`, `||`). The broker cannot honour it.
pub fn is_pipe_operator(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|b| b == b'|')
}

/// Renders an argument vector for display (never executed).
pub fn display_command_line(argv: &[String]) -> String {
    let mut out = String::new();
    for (i, arg) in argv.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let plain = !arg.is_empty()
            && arg.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'_' | b'.' | b'/' | b'-' | b':' | b'=' | b',' | b'@' | b'+' | b'%'
                    )
            });
        if plain {
            out.push_str(arg);
        } else {
            out.push('\'');
            out.push_str(&arg.replace('\'', "'\\''"));
            out.push('\'');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(s: &str) -> Vec<String> {
        split_command_line(s)
    }

    #[test]
    fn splits_like_the_stock_controller_example() {
        // Example from luci-app-commands: abc\ def "foo\"bar" abc'def'
        assert_eq!(
            split(r#"abc\ def "foo\"bar" abc'def'"#),
            vec!["abc def", "foo\"bar", "abcdef"]
        );
    }

    #[test]
    fn whitespace_quotes_and_empty_arguments() {
        assert_eq!(
            split("  ping   -c 3\t8.8.8.8 \n"),
            vec!["ping", "-c", "3", "8.8.8.8"]
        );
        assert_eq!(split(r#"a "" 'b c' `d e`"#), vec!["a", "", "b c", "d e"]);
        assert!(split("   ").is_empty());
        assert!(split("").is_empty());
    }

    #[test]
    fn shell_metacharacters_stay_literal() {
        assert_eq!(
            split("-c1 127.0.0.1; echo $(id -u) | tee /tmp/x && rm -rf / > /dev/null"),
            vec![
                "-c1",
                "127.0.0.1;",
                "echo",
                "$(id",
                "-u)",
                "|",
                "tee",
                "/tmp/x",
                "&&",
                "rm",
                "-rf",
                "/",
                ">",
                "/dev/null"
            ]
        );
    }

    #[test]
    fn backslash_rules_and_unterminated_input() {
        assert_eq!(split(r"a\\b c\'d"), vec![r"a\b", "c'd"]);
        assert_eq!(split(r#""a\nb" "c\$d" '\x'"#), vec![r"a\nb", "c$d", r"\x"]);
        assert_eq!(split("'open quote"), vec!["open quote"]);
        assert_eq!(split("abc\\"), vec!["abc"]);
    }

    #[test]
    fn pipe_operator_detection_and_display() {
        assert!(is_pipe_operator("|"));
        assert!(is_pipe_operator("||"));
        assert!(!is_pipe_operator("a|b"));
        assert!(!is_pipe_operator(""));
        assert_eq!(
            display_command_line(&["echo".into(), "a b".into(), "it's".into(), String::new()]),
            "echo 'a b' 'it'\\''s' ''"
        );
    }
}
