// SPDX-License-Identifier: GPL-3.0-or-later
//! Minimal POSIX Extended Regular Expression engine — covers the
//! `regcomp(REG_EXTENDED)`/`regexec` subset apt uses for package-name,
//! version, release, and task pattern matching.
//!
//! Supports: literals, `.`, `*`, `+`, `?`, `{m,n}` intervals, `[...]`
//! classes (ranges, `^` negation), `|` alternation, `()` grouping,
//! `^`/`$` anchors, and `\` escapes. Matching is unanchored
//! (regexec semantics: a match may start anywhere in the string).

/// Matching options mirroring regcomp flags.
#[derive(Debug, Clone, Copy)]
pub struct EreOpts {
    /// REG_ICASE — ASCII case-insensitive matching.
    pub icase: bool,
    /// REG_NEWLINE — `^`/`$` also match after/before `\n`, and `.`
    /// does not match `\n`.
    pub newline_anchors: bool,
}

impl Default for EreOpts {
    fn default() -> Self {
        Self {
            icase: true,
            newline_anchors: false,
        }
    }
}

#[derive(Debug)]
enum Ast {
    Char(char),
    Any,
    Class {
        neg: bool,
        items: Vec<(char, char)>,
    },
    Seq(Vec<Ast>),
    Alt(Vec<Ast>),
    /// (min, max); max == u32::MAX means unbounded.
    Rep(Box<Ast>, u32, u32),
    Bol,
    Eol,
}

struct Parser {
    s: Vec<char>,
    i: usize,
    /// `^` is an anchor only at the start of the ERE or right after
    /// `(` or `|` (POSIX); cleared after the first atom of a sequence.
    bol_ok: bool,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.s.get(self.i).copied()
    }
    fn peek_at(&self, off: usize) -> Option<char> {
        self.s.get(self.i + off).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.i += 1;
        }
        c
    }

    fn parse_alt(&mut self) -> Ast {
        let mut arms = vec![self.parse_seq()];
        while self.peek() == Some('|') {
            self.i += 1;
            self.bol_ok = true;
            arms.push(self.parse_seq());
        }
        if arms.len() == 1 {
            arms.pop().unwrap()
        } else {
            Ast::Alt(arms)
        }
    }

    fn parse_seq(&mut self) -> Ast {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            items.push(self.parse_rep());
            self.bol_ok = false;
        }
        match items.len() {
            0 => Ast::Seq(Vec::new()),
            1 => items.pop().unwrap(),
            _ => Ast::Seq(items),
        }
    }

    fn parse_rep(&mut self) -> Ast {
        let mut node = self.parse_atom();
        loop {
            let (min, max) = match self.peek() {
                Some('*') => {
                    self.i += 1;
                    (0, u32::MAX)
                }
                Some('+') => {
                    self.i += 1;
                    (1, u32::MAX)
                }
                Some('?') => {
                    self.i += 1;
                    (0, 1)
                }
                Some('{') => {
                    let save = self.i;
                    self.i += 1;
                    let mut min_s = String::new();
                    while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                        min_s.push(self.bump().unwrap());
                    }
                    if min_s.is_empty() {
                        self.i = save;
                        break;
                    }
                    let mut max_s = min_s.clone();
                    let mut bounded = true;
                    if self.peek() == Some(',') {
                        self.i += 1;
                        let mut mx = String::new();
                        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                            mx.push(self.bump().unwrap());
                        }
                        if mx.is_empty() {
                            bounded = false;
                            max_s = String::new();
                        } else {
                            max_s = mx;
                        }
                    }
                    if self.peek() != Some('}') {
                        self.i = save;
                        break;
                    }
                    self.i += 1;
                    let lo: u32 = min_s.parse().unwrap_or(0);
                    let hi: u32 = if bounded {
                        max_s.parse().unwrap_or(lo)
                    } else {
                        u32::MAX
                    };
                    (lo.min(hi), hi.max(lo))
                }
                _ => break,
            };
            node = Ast::Rep(Box::new(node), min, max);
        }
        node
    }

    fn parse_atom(&mut self) -> Ast {
        match self.bump() {
            Some('(') => {
                let saved = self.bol_ok;
                self.bol_ok = true;
                let inner = self.parse_alt();
                if self.peek() == Some(')') {
                    self.i += 1;
                }
                self.bol_ok = saved;
                inner
            }
            Some('[') => self.parse_class(),
            Some('.') => Ast::Any,
            Some('^') if self.bol_ok => Ast::Bol,
            Some('$') if matches!(self.peek(), None | Some(')') | Some('|')) => Ast::Eol,
            Some('\\') => match self.bump() {
                Some(c) => Ast::Char(c),
                None => Ast::Char('\\'),
            },
            Some(c) => Ast::Char(c),
            None => Ast::Seq(Vec::new()),
        }
    }

    fn parse_class(&mut self) -> Ast {
        let mut neg = false;
        if self.peek() == Some('^') {
            neg = true;
            self.i += 1;
        }
        let mut items: Vec<(char, char)> = Vec::new();
        let mut first = true;
        while let Some(c) = self.peek() {
            if c == ']' && !first {
                self.i += 1;
                break;
            }
            first = false;
            let lo = if c == '\\' {
                self.i += 1;
                self.bump().unwrap_or('\\')
            } else {
                self.bump().unwrap()
            };
            // `a-z` range; `-` is literal at the edges.
            if self.peek() == Some('-') && self.peek_at(1).is_some_and(|n| n != ']') {
                self.i += 1;
                let mut hi = self.bump().unwrap_or('-');
                if hi == '\\' {
                    hi = self.bump().unwrap_or('\\');
                }
                items.push((lo.min(hi), lo.max(hi)));
            } else {
                items.push((lo, lo));
            }
        }
        Ast::Class { neg, items }
    }
}

// --- NFA ------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Pred {
    Lit(char),
    Any,
    Set { neg: bool, items: Vec<(char, char)> },
}

#[derive(Debug)]
enum State {
    /// Consume one char matching `pred`, continue at `out`.
    Step {
        pred: Pred,
        out: usize,
    },
    /// Zero-width alternation.
    Split {
        a: usize,
        b: usize,
    },
    /// Zero-width: true at text start (or after `\n` with newline mode).
    Bol {
        out: usize,
    },
    /// Zero-width: true at text end (or before `\n` with newline mode).
    Eol {
        out: usize,
    },
    Match,
}

/// Patch site inside the state list — indices are relative to the
/// fragment-local vec and rebased by the caller.
#[derive(Debug, Clone, Copy)]
enum Patch {
    Out(usize),
    SplitB(usize),
}

fn patch(states: &mut [State], p: Patch, target: usize) {
    match p {
        Patch::Out(i) => match &mut states[i] {
            State::Step { out, .. } | State::Bol { out } | State::Eol { out } => *out = target,
            _ => {}
        },
        Patch::SplitB(i) => {
            if let State::Split { b, .. } = &mut states[i] {
                *b = target;
            }
        }
    }
}

/// Emit NFA states for `ast` into `states`; returns the entry state
/// index and the patch sites that lead to whatever follows (the
/// fragment's "outs"). `usize::MAX` entry means epsilon (matches
/// empty); epsilon fragments have no outs.
fn emit(ast: &Ast, states: &mut Vec<State>) -> (usize, Vec<Patch>) {
    match ast {
        Ast::Char(c) => {
            let id = states.len();
            states.push(State::Step {
                pred: Pred::Lit(*c),
                out: usize::MAX,
            });
            (id, vec![Patch::Out(id)])
        }
        Ast::Any => {
            let id = states.len();
            states.push(State::Step {
                pred: Pred::Any,
                out: usize::MAX,
            });
            (id, vec![Patch::Out(id)])
        }
        Ast::Class { neg, items } => {
            let id = states.len();
            states.push(State::Step {
                pred: Pred::Set {
                    neg: *neg,
                    items: items.clone(),
                },
                out: usize::MAX,
            });
            (id, vec![Patch::Out(id)])
        }
        Ast::Bol => {
            let id = states.len();
            states.push(State::Bol { out: usize::MAX });
            (id, vec![Patch::Out(id)])
        }
        Ast::Eol => {
            let id = states.len();
            states.push(State::Eol { out: usize::MAX });
            (id, vec![Patch::Out(id)])
        }
        Ast::Seq(items) => {
            let mut entry = usize::MAX;
            let mut outs: Vec<Patch> = Vec::new();
            for it in items {
                let (e, o) = emit(it, states);
                if e == usize::MAX {
                    continue;
                }
                if entry == usize::MAX {
                    entry = e;
                } else {
                    for p in outs.drain(..) {
                        patch(states, p, e);
                    }
                }
                outs = o;
            }
            (entry, outs)
        }
        Ast::Alt(arms) => {
            // Emit all arms first, then wire split chain.
            let mut arm_data = Vec::new();
            for a in arms {
                arm_data.push(emit(a, states));
            }
            let real: Vec<(usize, Vec<Patch>)> = arm_data
                .into_iter()
                .filter(|(e, _)| *e != usize::MAX)
                .collect();
            if real.is_empty() {
                return (usize::MAX, Vec::new());
            }
            let mut outs = Vec::new();
            let mut entry = usize::MAX;
            let mut prev_b = usize::MAX; // split whose .b awaits next arm
            for (k, (e, o)) in real.iter().enumerate() {
                outs.extend(o.iter().copied());
                if k + 1 == real.len() {
                    // Last arm: previous split's b points here.
                    if prev_b != usize::MAX {
                        patch(states, Patch::SplitB(prev_b), *e);
                    } else {
                        entry = *e;
                    }
                    continue;
                }
                let sp = states.len();
                states.push(State::Split {
                    a: *e,
                    b: usize::MAX,
                });
                if prev_b != usize::MAX {
                    patch(states, Patch::SplitB(prev_b), sp);
                } else {
                    entry = sp;
                }
                prev_b = sp;
            }
            (entry, outs)
        }
        Ast::Rep(inner, min, max) => {
            let mut entry = usize::MAX;
            let mut outs: Vec<Patch> = Vec::new();
            // `min` required concatenated copies.
            for _ in 0..*min {
                let (e, o) = emit(inner, states);
                if e == usize::MAX {
                    continue;
                }
                if entry == usize::MAX {
                    entry = e;
                } else {
                    for p in outs.drain(..) {
                        patch(states, p, e);
                    }
                }
                outs = o;
            }
            if *max == u32::MAX {
                // Unbounded tail: star loop `split -> body | exit`.
                if *min == 0 || entry == usize::MAX {
                    // Pure star (or epsilon body): entry is the split.
                    let sp = states.len();
                    states.push(State::Split {
                        a: usize::MAX,
                        b: usize::MAX,
                    });
                    let (be, bo) = emit(inner, states);
                    if be == usize::MAX {
                        // epsilon body — degenerate; treat as epsilon.
                        states.pop();
                        return (usize::MAX, Vec::new());
                    }
                    states[sp] = State::Split {
                        a: be,
                        b: usize::MAX,
                    };
                    for p in bo {
                        patch(states, p, sp);
                    }
                    if entry == usize::MAX {
                        entry = sp;
                    } else {
                        for p in outs.drain(..) {
                            patch(states, p, sp);
                        }
                    }
                    outs = vec![Patch::SplitB(sp)];
                } else {
                    // `x{n,}` = x{n} then star of x — but required copies
                    // already emitted; append star whose entry follows.
                    let sp = states.len();
                    states.push(State::Split {
                        a: usize::MAX,
                        b: usize::MAX,
                    });
                    for p in outs.drain(..) {
                        patch(states, p, sp);
                    }
                    let (be, bo) = emit(inner, states);
                    if be != usize::MAX {
                        states[sp] = State::Split {
                            a: be,
                            b: usize::MAX,
                        };
                        for p in bo {
                            patch(states, p, sp);
                        }
                    } else {
                        // epsilon body: split is pass-through.
                        states[sp] = State::Split {
                            a: usize::MAX,
                            b: usize::MAX,
                        };
                    }
                    outs = vec![Patch::SplitB(sp)];
                }
            } else {
                // Bounded optionals: (max-min) nested `body?`.
                let opt = (*max - *min) as usize;
                let mut opt_entry = usize::MAX;
                let mut opt_outs: Vec<Patch> = Vec::new();
                for _ in 0..opt {
                    let (be, bo) = emit(inner, states);
                    if be == usize::MAX {
                        continue;
                    }
                    let sp = states.len();
                    states.push(State::Split {
                        a: be,
                        b: usize::MAX,
                    });
                    // This optional's body exits continue to the NEXT
                    // optional's split (or to the fragment outs).
                    if opt_entry == usize::MAX {
                        opt_entry = sp;
                    } else {
                        for p in opt_outs.drain(..) {
                            patch(states, p, sp);
                        }
                    }
                    opt_outs = bo;
                    opt_outs.push(Patch::SplitB(sp));
                }
                if opt_entry != usize::MAX {
                    if entry == usize::MAX {
                        entry = opt_entry;
                    } else {
                        for p in outs.drain(..) {
                            patch(states, p, opt_entry);
                        }
                    }
                    outs = opt_outs;
                }
            }
            (entry, outs)
        }
    }
}

/// A compiled ERE — parse once, match many times (regcomp/regexec).
pub struct Ere {
    states: Vec<State>,
    start: usize,
}

impl Ere {
    /// Compile `pattern`. Invalid patterns are accepted leniently,
    /// matching the parser's error recovery.
    pub fn new(pattern: &str) -> Self {
        let mut p = Parser {
            s: pattern.chars().collect(),
            i: 0,
            bol_ok: true,
        };
        let ast = p.parse_alt();
        let mut states = vec![State::Match]; // state 0 = Match
        let (entry, outs) = emit(&ast, &mut states);
        if entry == usize::MAX {
            // Epsilon pattern (empty regex) matches everywhere: a
            // Split-free NFA whose start is Match itself.
            return Self {
                states,
                start: usize::MAX,
            };
        }
        for o in outs {
            patch(&mut states, o, 0);
        }
        Self {
            states,
            start: entry,
        }
    }

    /// regexec — unanchored search; `true` on any match.
    pub fn is_match(&self, text: &str, opts: EreOpts) -> bool {
        if self.start == usize::MAX {
            return true;
        }
        run(&self.states, self.start, text, opts)
    }
}

/// Compile `pattern` to an NFA and run the Pike VM over `text`.
pub fn is_match(pattern: &str, text: &str, opts: EreOpts) -> bool {
    Ere::new(pattern).is_match(text, opts)
}

fn run(states: &[State], start: usize, text: &str, opts: EreOpts) -> bool {
    let t: Vec<char> = text.chars().collect();
    let n = t.len();
    let mut clist: Vec<usize> = Vec::new(); // step states for current pos
    let mut seen = vec![false; states.len()];
    let bol = |pos: usize| pos == 0 || (opts.newline_anchors && pos > 0 && t[pos - 1] == '\n');
    let eol = |pos: usize| pos == n || (opts.newline_anchors && pos < n && t[pos] == '\n');
    let pred_ok = |pred: &Pred, c: char| -> bool {
        match pred {
            Pred::Lit(l) => {
                if opts.icase {
                    l.eq_ignore_ascii_case(&c)
                } else {
                    *l == c
                }
            }
            Pred::Any => !(opts.newline_anchors && c == '\n'),
            Pred::Set { neg, items } => {
                let cc = if opts.icase {
                    c.to_ascii_lowercase()
                } else {
                    c
                };
                let mut hit = items.iter().any(|(lo, hi)| {
                    let (lo, hi) = if opts.icase {
                        (lo.to_ascii_lowercase(), hi.to_ascii_lowercase())
                    } else {
                        (*lo, *hi)
                    };
                    cc >= lo && cc <= hi
                });
                if *neg {
                    hit = !hit;
                }
                hit
            }
        }
    };

    // Positions 0..=n; the sentinel char at pos == n is never consumed
    // (the loop breaks right after the epsilon closure there).
    let positions = t
        .iter()
        .copied()
        .enumerate()
        .chain(std::iter::once((n, '\0')));
    for (pos, c) in positions {
        // Epsilon closure of clist ∪ {start} at `pos`.
        for v in seen.iter_mut() {
            *v = false;
        }
        let mut steps: Vec<usize> = Vec::new();
        let mut stack = std::mem::take(&mut clist);
        stack.push(start);
        while let Some(s) = stack.pop() {
            if seen[s] {
                continue;
            }
            seen[s] = true;
            match &states[s] {
                State::Split { a, b } => {
                    stack.push(*a);
                    stack.push(*b);
                }
                State::Bol { out } => {
                    if bol(pos) {
                        stack.push(*out);
                    }
                }
                State::Eol { out } => {
                    if eol(pos) {
                        stack.push(*out);
                    }
                }
                State::Match => return true,
                State::Step { .. } => steps.push(s),
            }
        }
        if pos == n {
            break;
        }
        for s in steps {
            if let State::Step { pred, out } = &states[s] {
                if pred_ok(pred, c) {
                    clist.push(*out);
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pat: &str, text: &str) -> bool {
        is_match(pat, text, EreOpts::default())
    }

    #[test]
    fn literals_and_dot() {
        // Arrange + Act + Assert
        assert!(m("bash", "bash"));
        assert!(m("bash", "xxbashyy")); // unanchored
        assert!(!m("bash", "bsh"));
        assert!(m("b.sh", "bash"));
        assert!(m("b.sh", "b\nsh")); // no REG_NEWLINE: . matches \n
        assert!(!is_match(
            "b.sh",
            "b\nsh",
            EreOpts {
                icase: true,
                newline_anchors: true
            }
        ));
    }

    #[test]
    fn quantifiers() {
        assert!(m("ab*c", "ac"));
        assert!(m("ab*c", "abbbc"));
        assert!(!m("ab*c", "ab"));
        assert!(m("ab+c", "abc"));
        assert!(!m("ab+c", "ac"));
        assert!(m("colou?r", "color"));
        assert!(m("colou?r", "colour"));
        assert!(m("a{2,3}", "aa"));
        assert!(m("a{2,3}", "aaa"));
        assert!(m("a{2,3}", "aaaa")); // unanchored: first 3 match
        assert!(!m("^a{2,3}$", "aaaa"));
        assert!(m("a{2,}", "aaaaaa"));
        assert!(!m("^a{2,}$", "a"));
    }

    #[test]
    fn alternation_and_groups() {
        assert!(m("cat|dog", "hotdog"));
        assert!(m("(foo|bar)baz", "xxbarbaz"));
        assert!(m("a(bc)*d", "abcbcd"));
        assert!(m("^(foo|bar)$", "bar"));
        assert!(!m("^(foo|bar)$", "foobar"));
    }

    #[test]
    fn anchors() {
        assert!(m("^bash", "bash-completion"));
        assert!(!m("^bash", "xbash"));
        assert!(m("sh$", "bash"));
        assert!(!m("sh$", "shx"));
    }

    #[test]
    fn classes() {
        assert!(m("[a-c]+", "abcabc"));
        assert!(!m("[a-c]+", "xyz"));
        assert!(m("[^a-c]+", "xyz"));
        assert!(m("[]a]+", "]a]"));
        assert!(m("[a-]", "-"));
    }

    #[test]
    fn icase_and_newline() {
        assert!(m("BASH", "bash")); // icase default
        assert!(!is_match(
            "BASH",
            "bash",
            EreOpts {
                icase: false,
                newline_anchors: false
            }
        ));
        assert!(is_match(
            "^b",
            "a\nb",
            EreOpts {
                icase: true,
                newline_anchors: true
            }
        ));
        assert!(!is_match(
            "^b",
            "a\nb",
            EreOpts {
                icase: true,
                newline_anchors: false
            }
        ));
        assert!(!is_match(
            "a.c",
            "a\nc",
            EreOpts {
                icase: true,
                newline_anchors: true
            }
        ));
    }

    #[test]
    fn escapes() {
        assert!(m(r"a\.b", "a.b"));
        assert!(!m(r"a\.b", "axb"));
        assert!(m(r"\(x\)", "(x)"));
    }
}
