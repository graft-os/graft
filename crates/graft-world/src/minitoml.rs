//! A small TOML reader for the state files libdnf5 writes (`/usr/lib/sysimage/libdnf5/*.toml`),
//! into `serde_json::Value`. It covers what those files use: `[dotted.table]` headers, bare and
//! quoted keys, basic and literal strings, booleans, integers, arrays (over several lines, with
//! trailing commas) and inline tables. Anything else is an error, never a guess.

use serde_json::{Map, Value};

pub fn parse(src: &str) -> Result<Value, String> {
    let mut p = Parser {
        s: src.as_bytes(),
        i: 0,
    };
    let mut root = Map::new();
    let mut path: Vec<String> = Vec::new();
    loop {
        p.skip_ws_and_comments(true);
        let Some(c) = p.peek() else {
            break;
        };
        if c == b'[' {
            p.i += 1;
            if p.peek() == Some(b'[') {
                return Err(p.err("arrays of tables are not supported"));
            }
            path = p.key_path()?;
            p.skip_ws_and_comments(false);
            p.expect(b']')?;
            table_at(&mut root, &path).map_err(|e| p.err(&e))?;
        } else {
            let key = p.key_path()?;
            p.skip_ws_and_comments(false);
            p.expect(b'=')?;
            p.skip_ws_and_comments(false);
            let v = p.value()?;
            let (last, parents) = key.split_last().ok_or_else(|| p.err("empty key"))?;
            let full: Vec<String> = path.iter().chain(parents).cloned().collect();
            let t = table_at(&mut root, &full).map_err(|e| p.err(&e))?;
            t.insert(last.clone(), v);
        }
        p.skip_ws_and_comments(false);
        match p.peek() {
            None | Some(b'\n') | Some(b'\r') => {}
            Some(_) => return Err(p.err("expected the end of the line")),
        }
    }
    Ok(Value::Object(root))
}

fn table_at<'a>(
    root: &'a mut Map<String, Value>,
    path: &[String],
) -> Result<&'a mut Map<String, Value>, String> {
    let mut t = root;
    for k in path {
        let slot = t
            .entry(k.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        t = slot
            .as_object_mut()
            .ok_or_else(|| format!("`{}` is not a table", k))?;
    }
    Ok(t)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn err(&self, msg: &str) -> String {
        let line = self.s[..self.i.min(self.s.len())]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1;
        format!("line {}: {}", line, msg)
    }

    fn expect(&mut self, c: u8) -> Result<(), String> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            Err(self.err(&format!("expected `{}`", c as char)))
        }
    }

    /// Skips spaces and `#` comments, and newlines too when `newlines`.
    fn skip_ws_and_comments(&mut self, newlines: bool) {
        while let Some(c) = self.peek() {
            match c {
                b' ' | b'\t' => self.i += 1,
                b'\n' | b'\r' if newlines => self.i += 1,
                b'#' => {
                    while self.peek().is_some_and(|c| c != b'\n') {
                        self.i += 1;
                    }
                }
                _ => break,
            }
        }
    }

    /// `a.b."c d"`
    fn key_path(&mut self) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        loop {
            self.skip_ws_and_comments(false);
            let k = match self.peek() {
                Some(b'"') | Some(b'\'') => self.string()?,
                _ => {
                    let start = self.i;
                    while self
                        .peek()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                    {
                        self.i += 1;
                    }
                    if start == self.i {
                        return Err(self.err("expected a key"));
                    }
                    String::from_utf8_lossy(&self.s[start..self.i]).into_owned()
                }
            };
            out.push(k);
            self.skip_ws_and_comments(false);
            if self.peek() == Some(b'.') {
                self.i += 1;
            } else {
                return Ok(out);
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        let quote = self.peek().ok_or_else(|| self.err("expected a string"))?;
        if self.s[self.i..].starts_with(&[quote, quote, quote]) {
            return Err(self.err("multi-line strings are not supported"));
        }
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = self.peek().ok_or_else(|| self.err("unterminated string"))?;
            self.i += 1;
            match c {
                b'\n' => return Err(self.err("unterminated string")),
                c if c == quote => break,
                b'\\' if quote == b'"' => {
                    let e = self.peek().ok_or_else(|| self.err("unterminated string"))?;
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' | b'U' => {
                            let n = if e == b'u' { 4 } else { 8 };
                            let hex = self
                                .s
                                .get(self.i..self.i + n)
                                .ok_or_else(|| self.err("bad unicode escape"))?;
                            self.i += n;
                            let ch = u32::from_str_radix(&String::from_utf8_lossy(hex), 16)
                                .ok()
                                .and_then(char::from_u32)
                                .ok_or_else(|| self.err("bad unicode escape"))?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(self.err("unknown escape")),
                    }
                }
                c => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| self.err("string is not UTF-8"))
    }

    fn value(&mut self) -> Result<Value, String> {
        match self.peek() {
            Some(b'"') | Some(b'\'') => Ok(Value::String(self.string()?)),
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_ws_and_comments(true);
                    if self.peek() == Some(b']') {
                        self.i += 1;
                        return Ok(Value::Array(items));
                    }
                    items.push(self.value()?);
                    self.skip_ws_and_comments(true);
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {}
                        _ => return Err(self.err("expected `,` or `]`")),
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut t = Map::new();
                loop {
                    self.skip_ws_and_comments(false);
                    if self.peek() == Some(b'}') {
                        self.i += 1;
                        return Ok(Value::Object(t));
                    }
                    let key = self.key_path()?;
                    self.expect(b'=')?;
                    self.skip_ws_and_comments(false);
                    let v = self.value()?;
                    let (last, parents) = key.split_last().ok_or_else(|| self.err("empty key"))?;
                    table_at(&mut t, parents)
                        .map_err(|e| self.err(&e))?
                        .insert(last.clone(), v);
                    self.skip_ws_and_comments(false);
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {}
                        _ => return Err(self.err("expected `,` or `}`")),
                    }
                }
            }
            _ => {
                let start = self.i;
                while self
                    .peek()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'+' | b'_'))
                {
                    self.i += 1;
                }
                match &self.s[start..self.i] {
                    b"true" => Ok(Value::Bool(true)),
                    b"false" => Ok(Value::Bool(false)),
                    w => String::from_utf8_lossy(w)
                        .replace('_', "")
                        .parse::<i64>()
                        .map(Value::from)
                        .map_err(|_| {
                            self.i = start;
                            self.err("unsupported value")
                        }),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_libdnf5_state_files() {
        let groups = r#"version = "1.0"

[groups]
[groups.kde-apps]
package_types = ["mandatory", "default", "conditional"]
packages = [
    "kcalc",
    "okular", # a comment
]
userinstalled = false

[groups."odd name"]
packages = []
userinstalled = true
"#;
        let v = parse(groups).unwrap();
        assert_eq!(v["version"], "1.0");
        assert_eq!(v["groups"]["kde-apps"]["packages"][1], "okular");
        assert_eq!(v["groups"]["kde-apps"]["userinstalled"], false);
        assert_eq!(v["groups"]["odd name"]["userinstalled"], true);

        let envs = r#"version = "1.0"

[environments]
kde-desktop-environment = {groups = [
    "core",
    "kde-desktop",
]}
"#;
        let v = parse(envs).unwrap();
        assert_eq!(
            v["environments"]["kde-desktop-environment"]["groups"][1],
            "kde-desktop"
        );
        let v =
            parse("[packages]\n\"7zip.x86_64\" = {reason = \"Dependency\"}\nn = 1_000\n").unwrap();
        assert_eq!(v["packages"]["7zip.x86_64"]["reason"], "Dependency");
        assert_eq!(v["packages"]["n"], 1000);
    }

    #[test]
    fn rejects_what_it_does_not_understand() {
        assert!(parse("a = 1.5\n").is_err());
        assert!(parse("[[x]]\n").is_err());
        assert!(parse("a = \"open\n").is_err());
        assert!(parse("a = 1 b = 2\n").is_err());
        assert!(parse("a = 1\n[a]\n").is_err());
    }
}
