//! Safe, bounded recursive-descent evaluator for gettext `Plural-Forms`
//! expressions plus CLDR fallback pluralization across languages.

const MAX_DEPTH: usize = 32;

/// Evaluates a gettext `Plural-Forms` header (`"...; plural=<expr>;"`) for `n`.
pub fn eval_plural_header(header: &str, n: i64) -> Option<i64> {
    let idx = header.find("plural=")?;
    let expr = &header[idx + 7..];
    let expr = expr.split(';').next().unwrap_or(expr).trim();
    let tokens = tokenize(expr)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        n,
        depth: 0,
    };
    let val = parser.parse_ternary()?;
    if parser.pos != parser.tokens.len() {
        return None;
    }
    Some(val)
}

/// Built-in CLDR plural form index fallback when a catalog has no `Plural-Forms` header.
pub fn cldr_plural(lang: &str, n: i64) -> i64 {
    let base = lang
        .split(['-', '_'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let a = n.unsigned_abs();
    match base.as_str() {
        // Russian, Ukrainian, Belarusian, Serbian, Croatian, Bosnian
        "ru" | "uk" | "be" | "sr" | "hr" | "bs" => {
            let m10 = a % 10;
            let m100 = a % 100;
            if m10 == 1 && m100 != 11 {
                0
            } else if (2..=4).contains(&m10) && !(12..=14).contains(&m100) {
                1
            } else {
                2
            }
        }
        // Slovenian
        "sl" => match a % 100 {
            1 => 0,
            2 => 1,
            3 | 4 => 2,
            _ => 3,
        },
        // Polish
        "pl" => {
            let m10 = a % 10;
            let m100 = a % 100;
            if a == 1 {
                0
            } else if (2..=4).contains(&m10) && !(12..=14).contains(&m100) {
                1
            } else {
                2
            }
        }
        // Czech, Slovak
        "cs" | "sk" => {
            if a == 1 {
                0
            } else if (2..=4).contains(&a) {
                1
            } else {
                2
            }
        }
        // French
        "fr" => i64::from(a > 1),
        // Japanese, Chinese, Korean, Vietnamese, Turkish
        "ja" | "zh" | "ko" | "vi" | "tr" => 0,
        // English, German, Dutch, Spanish, Italian, etc.
        _ => i64::from(a != 1),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    Num(i64),
    N,
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Not,
    QMark,
    Colon,
    LParen,
    RParen,
}

fn tokenize(s: &str) -> Option<Vec<Tok>> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if out.len() > 256 {
            return None;
        }
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let v = std::str::from_utf8(&bytes[start..i])
                    .ok()?
                    .parse::<i64>()
                    .ok()?;
                out.push(Tok::Num(v));
            }
            b'n' => {
                out.push(Tok::N);
                i += 1;
            }
            b'&' if bytes.get(i + 1) == Some(&b'&') => {
                out.push(Tok::And);
                i += 2;
            }
            b'|' if bytes.get(i + 1) == Some(&b'|') => {
                out.push(Tok::Or);
                i += 2;
            }
            b'=' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Tok::Eq);
                i += 2;
            }
            b'!' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Tok::Ne);
                i += 2;
            }
            b'!' => {
                out.push(Tok::Not);
                i += 1;
            }
            b'<' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Tok::Le);
                i += 2;
            }
            b'<' => {
                out.push(Tok::Lt);
                i += 1;
            }
            b'>' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Tok::Ge);
                i += 2;
            }
            b'>' => {
                out.push(Tok::Gt);
                i += 1;
            }
            b'+' => {
                out.push(Tok::Add);
                i += 1;
            }
            b'-' => {
                out.push(Tok::Sub);
                i += 1;
            }
            b'*' => {
                out.push(Tok::Mul);
                i += 1;
            }
            b'/' => {
                out.push(Tok::Div);
                i += 1;
            }
            b'%' => {
                out.push(Tok::Mod);
                i += 1;
            }
            b'?' => {
                out.push(Tok::QMark);
                i += 1;
            }
            b':' => {
                out.push(Tok::Colon);
                i += 1;
            }
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            _ => return None,
        }
    }
    Some(out)
}

struct Parser<'a> {
    tokens: &'a [Tok],
    pos: usize,
    n: i64,
    depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<Tok> {
        self.tokens.get(self.pos).copied()
    }

    fn eat(&mut self, want: Tok) -> bool {
        if self.peek() == Some(want) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn enter(&mut self) -> Option<()> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        Some(())
    }

    fn parse_ternary(&mut self) -> Option<i64> {
        self.enter()?;
        let cond = self.parse_or()?;
        let res = if self.eat(Tok::QMark) {
            let then_v = self.parse_ternary()?;
            if !self.eat(Tok::Colon) {
                self.depth -= 1;
                return None;
            }
            let else_v = self.parse_ternary()?;
            if cond != 0 {
                then_v
            } else {
                else_v
            }
        } else {
            cond
        };
        self.depth -= 1;
        Some(res)
    }

    fn parse_or(&mut self) -> Option<i64> {
        let mut lhs = self.parse_and()?;
        while self.eat(Tok::Or) {
            let rhs = self.parse_and()?;
            lhs = i64::from(lhs != 0 || rhs != 0);
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<i64> {
        let mut lhs = self.parse_eq()?;
        while self.eat(Tok::And) {
            let rhs = self.parse_eq()?;
            lhs = i64::from(lhs != 0 && rhs != 0);
        }
        Some(lhs)
    }

    fn parse_eq(&mut self) -> Option<i64> {
        let mut lhs = self.parse_rel()?;
        loop {
            if self.eat(Tok::Eq) {
                let rhs = self.parse_rel()?;
                lhs = i64::from(lhs == rhs);
            } else if self.eat(Tok::Ne) {
                let rhs = self.parse_rel()?;
                lhs = i64::from(lhs != rhs);
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_rel(&mut self) -> Option<i64> {
        let mut lhs = self.parse_add()?;
        loop {
            if self.eat(Tok::Lt) {
                let rhs = self.parse_add()?;
                lhs = i64::from(lhs < rhs);
            } else if self.eat(Tok::Le) {
                let rhs = self.parse_add()?;
                lhs = i64::from(lhs <= rhs);
            } else if self.eat(Tok::Gt) {
                let rhs = self.parse_add()?;
                lhs = i64::from(lhs > rhs);
            } else if self.eat(Tok::Ge) {
                let rhs = self.parse_add()?;
                lhs = i64::from(lhs >= rhs);
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_add(&mut self) -> Option<i64> {
        let mut lhs = self.parse_mul()?;
        loop {
            if self.eat(Tok::Add) {
                let rhs = self.parse_mul()?;
                lhs = lhs.checked_add(rhs)?;
            } else if self.eat(Tok::Sub) {
                let rhs = self.parse_mul()?;
                lhs = lhs.checked_sub(rhs)?;
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_mul(&mut self) -> Option<i64> {
        let mut lhs = self.parse_unary()?;
        loop {
            if self.eat(Tok::Mul) {
                let rhs = self.parse_unary()?;
                lhs = lhs.checked_mul(rhs)?;
            } else if self.eat(Tok::Div) {
                let rhs = self.parse_unary()?;
                if rhs == 0 {
                    return None;
                }
                lhs = lhs.checked_div(rhs)?;
            } else if self.eat(Tok::Mod) {
                let rhs = self.parse_unary()?;
                if rhs == 0 {
                    return None;
                }
                lhs = lhs.checked_rem(rhs)?;
            } else {
                break;
            }
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<i64> {
        if self.eat(Tok::Not) {
            self.enter()?;
            let v = self.parse_unary()?;
            self.depth -= 1;
            return Some(i64::from(v == 0));
        }
        if self.eat(Tok::Sub) {
            self.enter()?;
            let v = self.parse_unary()?;
            self.depth -= 1;
            return v.checked_neg();
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Option<i64> {
        match self.peek()? {
            Tok::Num(v) => {
                self.pos += 1;
                Some(v)
            }
            Tok::N => {
                self.pos += 1;
                Some(self.n)
            }
            Tok::LParen => {
                self.pos += 1;
                let v = self.parse_ternary()?;
                if !self.eat(Tok::RParen) {
                    return None;
                }
                Some(v)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_slovenian_and_russian_plural_headers() {
        let sl = "nplurals=4; plural=(n%100==1 ? 0 : n%100==2 ? 1 : n%100==3 || n%100==4 ? 2 : 3);";
        assert_eq!(eval_plural_header(sl, 1), Some(0));
        assert_eq!(eval_plural_header(sl, 2), Some(1));
        assert_eq!(eval_plural_header(sl, 103), Some(2));
        assert_eq!(eval_plural_header(sl, 5), Some(3));

        assert_eq!(eval_plural_header("plural=n/0;", 5), None);
        assert_eq!(cldr_plural("ru", 21), 0);
        assert_eq!(cldr_plural("ru", 22), 1);
        assert_eq!(cldr_plural("ru", 25), 2);
        assert_eq!(cldr_plural("en", 101), 1);
    }

    /// Round 4 (B8): signs count as nesting, like parentheses.
    #[test]
    fn signs_and_parentheses_share_the_limit_of_nesting() {
        let eval = |expr: &str| eval_plural_header(&format!("nplurals=2; plural={expr};"), 5);
        for (open, close) in [("!", ""), ("-", ""), ("(", ")"), ("!(", ")")] {
            let nested =
                |depth: usize| eval(&format!("{}n{}", open.repeat(depth), close.repeat(depth)));
            assert!(nested(10).is_some(), "{open}");
            assert!(nested(MAX_DEPTH).is_none(), "{open}");
            assert!(nested(100).is_none(), "{open}");
        }
        // Only nested signs count, not all there are.
        assert_eq!(eval(&["!!n"; 40].join("+")), Some(40));
        assert_eq!(eval("!(n==1)&&-n<-4"), Some(1));
    }
}
