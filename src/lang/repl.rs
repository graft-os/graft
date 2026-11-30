//! Interactive read-eval-print loop (`graft repl`).
//!
//! The session keeps the source of every accepted top-level `let` / `import` and re-checks
//! and re-evaluates it together with each new input, so later lines see earlier bindings with
//! exactly the semantics of a `.graft` file (lazy records, `self`/`super`, imports, ...).

use crate::lang::ast::Item;
use crate::lang::eval::Evaluator;
use crate::lang::parser::Parser;
use crate::lang::span::Diagnostic;
use crate::lang::types::TypeChecker;
use std::fs;
use std::path::PathBuf;

pub const HELP: &str = "\
Enter `let name = expr`, `import x from ...`, or any expression.
Commands:
  :t <expr>       show the static type of an expression
  :env            list the bindings defined so far
  :load <file>    load a .graft file's bindings into the session
  :reset          forget all bindings
  :help           show this help
  :q, :quit       exit
Unfinished input (open brackets, strings) continues on the next line.";

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Text to print (may be empty).
    Output(String),
    /// Input is incomplete; read another line and resubmit the whole buffer.
    NeedMore,
    /// A rendered diagnostic.
    Error(String),
    Quit,
}

pub struct Session {
    defs: String,
    base_dir: Option<PathBuf>,
}

impl Session {
    pub fn new(base_dir: Option<PathBuf>) -> Self {
        Session {
            defs: String::new(),
            base_dir,
        }
    }

    fn candidate(&self, input: &str) -> String {
        if self.defs.is_empty() {
            input.to_string()
        } else {
            // `;` ends the previous item: a newline alone would let juxtaposition glue the
            // input onto the last definition (`let xs = range(1, 5)` + `xs` = `range(1, 5)(xs)`).
            format!("{}\n;\n{}", self.defs, input)
        }
    }

    fn render(&self, d: &Diagnostic, src: &str) -> String {
        d.render("<repl>", src).trim_end().to_string()
    }

    pub fn submit(&mut self, input: &str) -> Outcome {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Outcome::Output(String::new());
        }
        if let Some(cmd) = trimmed.strip_prefix(':') {
            return self.command(cmd);
        }
        let program = match Parser::parse_source(input) {
            Ok(p) => p,
            Err(d) if is_incomplete(&d, input) => return Outcome::NeedMore,
            Err(d) => return Outcome::Error(self.render(&d, input)),
        };
        let src = self.candidate(input);
        let full = match Parser::parse_source(&src) {
            Ok(p) => p,
            Err(d) => return Outcome::Error(self.render(&d, &src)),
        };
        let mut checker = TypeChecker::with_base_dir(self.base_dir.clone());
        let types = match checker.check_program(&full) {
            Ok(t) => t,
            Err(d) => return Outcome::Error(self.render(&d, &src)),
        };
        let mut evaluator = Evaluator::with_base_dir(self.base_dir.clone());
        let out = match evaluator.eval_program(&full) {
            Ok(o) => o,
            Err(d) => return Outcome::Error(self.render(&d, &src)),
        };

        let mut lines = Vec::new();
        let mut has_expr = false;
        for item in &program.items {
            match item {
                Item::Let { name, .. } => {
                    let ty = types.get(name).map(|t| t.to_string()).unwrap_or_default();
                    let val = out
                        .bindings
                        .get(name)
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    lines.push(format!("{} : {} = {}", name, ty, val));
                }
                Item::ImportRegistry { alias, .. } | Item::ImportFile { alias, .. } => {
                    let ty = types.get(alias).map(|t| t.to_string()).unwrap_or_default();
                    lines.push(format!("{} : {}", alias, ty));
                }
                Item::Expr(_) => has_expr = true,
            }
        }
        if has_expr {
            let ty = types.get("_").map(|t| t.to_string()).unwrap_or_default();
            let val = out
                .bindings
                .get("_")
                .map(|v| v.to_string())
                .unwrap_or_default();
            lines.push(format!("{} : {}", val, ty));
            // Only pure definitions are kept, so bare expressions are never replayed.
            if program.items.iter().any(|i| !matches!(i, Item::Expr(_))) {
                lines.push("(note: input mixing definitions and expressions is not kept)".into());
            }
        } else {
            self.defs = src;
        }
        Outcome::Output(lines.join("\n"))
    }

    fn command(&mut self, cmd: &str) -> Outcome {
        let (name, arg) = match cmd.split_once(char::is_whitespace) {
            Some((n, a)) => (n, a.trim()),
            None => (cmd, ""),
        };
        match name {
            "q" | "quit" | "exit" => Outcome::Quit,
            "help" | "h" | "?" => Outcome::Output(HELP.to_string()),
            "reset" => {
                self.defs.clear();
                Outcome::Output("session cleared".into())
            }
            "env" => {
                if self.defs.is_empty() {
                    return Outcome::Output("(no bindings)".into());
                }
                let Ok(prog) = Parser::parse_source(&self.defs) else {
                    return Outcome::Output(String::new());
                };
                let mut checker = TypeChecker::with_base_dir(self.base_dir.clone());
                match checker.check_program(&prog) {
                    Ok(types) => Outcome::Output(
                        types
                            .iter()
                            .map(|(k, t)| format!("{} : {}", k, t))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    ),
                    Err(d) => Outcome::Error(self.render(&d, &self.defs)),
                }
            }
            "t" | "type" => {
                if arg.is_empty() {
                    return Outcome::Error("usage: :t <expr>".into());
                }
                let src = self.candidate(arg);
                let prog = match Parser::parse_source(&src) {
                    Ok(p) => p,
                    Err(d) => return Outcome::Error(self.render(&d, &src)),
                };
                let mut checker = TypeChecker::with_base_dir(self.base_dir.clone());
                match checker.check_program(&prog) {
                    Ok(types) => {
                        Outcome::Output(types.get("_").map(|t| t.to_string()).unwrap_or_else(
                            || "(not an expression; use :env to see bindings)".into(),
                        ))
                    }
                    Err(d) => Outcome::Error(self.render(&d, &src)),
                }
            }
            "load" | "l" => {
                if arg.is_empty() {
                    return Outcome::Error("usage: :load <file.graft>".into());
                }
                let path = PathBuf::from(arg);
                let text = match fs::read_to_string(&path) {
                    Ok(t) => t,
                    Err(e) => return Outcome::Error(format!("cannot read {}: {}", arg, e)),
                };
                // Imports inside the file resolve relative to it.
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    self.base_dir = Some(parent.to_path_buf());
                }
                match self.submit(&text) {
                    Outcome::Output(o) => Outcome::Output(o),
                    Outcome::NeedMore => Outcome::Error(format!("{}: unexpected end of file", arg)),
                    other => other,
                }
            }
            other => Outcome::Error(format!("unknown command ':{}' (try :help)", other)),
        }
    }
}

/// True when a parse error is caused by the input ending early (open bracket/string).
fn is_incomplete(d: &Diagnostic, input: &str) -> bool {
    let at_end = d.span.start >= input.trim_end().len();
    at_end || d.message.contains("end of file") || d.message.contains("unterminated")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(s: &mut Session, input: &str) -> String {
        match s.submit(input) {
            Outcome::Output(o) => o,
            other => panic!("expected output for {:?}, got {:?}", input, other),
        }
    }

    #[test]
    fn bindings_persist_and_expressions_print_value_and_type() {
        let mut s = Session::new(None);
        assert_eq!(out(&mut s, "let x = 41"), "x : Int = 41");
        assert_eq!(out(&mut s, "x + 1"), "42 : Int");
        assert_eq!(
            out(&mut s, "let r = { a = x, b = \"${toString(self.a)}!\" }"),
            "r : { a: Int, b: String } = { a = 41, b = \"41!\" }"
        );
        assert_eq!(out(&mut s, ":t r.b"), "String");
        assert!(out(&mut s, ":env").contains("x : Int"));
    }

    #[test]
    fn inputs_are_not_glued_onto_the_previous_definition() {
        let mut s = Session::new(None);
        assert_eq!(
            out(&mut s, "let xs = range(1, 4)"),
            "xs : List<Int> = [1, 2, 3]"
        );
        assert_eq!(
            out(&mut s, "xs |> map(\\x -> x * 2)"),
            "[2, 4, 6] : List<Int>"
        );
        assert_eq!(
            out(&mut s, ":t { a = 1 } |> mapValues(\\k, v -> toString v)"),
            "{ a: String }"
        );
        assert_eq!(out(&mut s, "let ys = xs"), "ys : List<Int> = [1, 2, 3]");
        assert_eq!(out(&mut s, "ys"), "[1, 2, 3] : List<Int>");
    }

    #[test]
    fn incomplete_input_asks_for_more_and_errors_do_not_poison_the_session() {
        let mut s = Session::new(None);
        assert_eq!(s.submit("let xs = [1,"), Outcome::NeedMore);
        assert_eq!(out(&mut s, "let xs = [1,\n 2]"), "xs : List<Int> = [1, 2]");
        assert!(matches!(
            s.submit("let bad = xs ++ \"s\""),
            Outcome::Error(_)
        ));
        assert_eq!(out(&mut s, "len(xs)"), "2 : Int");
        assert!(matches!(s.submit(":nope"), Outcome::Error(_)));
        assert_eq!(s.submit(":q"), Outcome::Quit);
        out(&mut s, ":reset");
        assert!(matches!(s.submit("xs"), Outcome::Error(_)));
    }
}
