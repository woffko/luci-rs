//! Command-line word splitting for UCI-configured custom commands.
//!
//! The stock `luci-app-commands` controller splits `luci.@command[].command`
//! and the operator-supplied arguments into words and then hands a re-quoted
//! string to a shell. The broker never runs a shell: it splits with the same
//! quoting rules and executes the resulting argument vector directly, so no
//! character has a special meaning beyond quoting.

/// A single parsed word from a command line, remembering whether any
/// character in it was quoted or backslash-escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWord {
    pub value: String,
    pub quoted: bool,
}

/// Splits `input` into arguments, recording whether each word had quoting.
///
/// - Unquoted whitespace separates arguments.
/// - `'…'` and `"…"` group characters into one argument; the quote characters
///   themselves are removed. Inside single quotes everything is literal.
/// - Outside quotes a backslash makes the next character literal. Inside
///   double quotes it does so only before `"`, `\`, `$` and `` ` ``; otherwise
///   the backslash is kept.
/// - Nothing is expanded: `$VAR`, `$(…)`, globs, `;`, `|`, `&`, `<`, `>` are
///   plain characters of an argument.
/// - An unterminated quote extends to the end of the input; a trailing lone
///   backslash outside quotes is dropped without creating an empty word.
pub fn split_command_words(input: &str) -> Vec<ParsedWord> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut was_quoted = false;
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
                        args.push(ParsedWord {
                            value: std::mem::take(&mut current),
                            quoted: was_quoted,
                        });
                        in_token = false;
                        was_quoted = false;
                    }
                } else if matches!(c, '\'' | '"') {
                    quote = Some(c);
                    in_token = true;
                    was_quoted = true;
                } else if c == '\\' {
                    if let Some(next) = chars.next() {
                        in_token = true;
                        was_quoted = true;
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
        args.push(ParsedWord {
            value: current,
            quoted: was_quoted,
        });
    }
    args
}

/// Splits `input` into plain argument strings.
pub fn split_command_line(input: &str) -> Vec<String> {
    split_command_words(input)
        .into_iter()
        .map(|w| w.value)
        .collect()
}

/// Returns `true` for a word that the stock controller would hand to the
/// shell as a pipe operator (`|`, `||`). The broker cannot honour it.
pub fn is_pipe_operator(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|b| b == b'|')
}

/// Returns `Some(reason)` if an unquoted template word contains shell control
/// syntax (pipelines, command chaining, redirection, command substitution) that
/// direct `execve` cannot faithfully reproduce. Quoted literals such as
/// `awk -F "|"` or `grep -E "a|b"` are accepted.
pub fn unsupported_template_syntax(word: &ParsedWord) -> Option<&'static str> {
    if word.quoted {
        return None;
    }
    let s = word.value.as_str();
    if is_pipe_operator(s) || s.contains('|') {
        return Some("shell pipelines");
    }
    if matches!(s, ";" | "&" | "&&") || s.ends_with(';') || s.contains("&&") || s.contains("||") {
        return Some("shell command chaining");
    }
    if s.contains('>') || s.contains('<') {
        return Some("shell redirections");
    }
    if s.contains("$(") || s.contains('`') {
        return Some("shell command substitution");
    }
    None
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
        assert_eq!(split(r#"a "" 'b c'"#), vec!["a", "", "b c"]);
        assert!(split("   ").is_empty());
        assert!(split("").is_empty());
        assert_eq!(split("echo \\"), vec!["echo"]);
        assert!(split("\\").is_empty());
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
        // Quoted pipes stay allowed, while unquoted shell operators are rejected.
        let quoted = split_command_words(r#"awk -F "|" '{print $1}'"#);
        assert!(quoted
            .iter()
            .all(|w| unsupported_template_syntax(w).is_none()));
        let unquoted = split_command_words("dmesg | tail");
        assert!(unquoted
            .iter()
            .any(|w| unsupported_template_syntax(w).is_some()));
        let redir = split_command_words("cat /proc/uptime >/tmp/out");
        assert!(redir
            .iter()
            .any(|w| unsupported_template_syntax(w).is_some()));
        assert_eq!(
            display_command_line(&["echo".into(), "a b".into(), "it's".into(), String::new()]),
            "echo 'a b' 'it'\\''s' ''"
        );
    }
}
