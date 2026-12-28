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
    /// Open `(` groups — a `)` only closes a sequence while > 0;
    /// unmatched `)` is a literal (glibc regcomp behavior).
    depth: usize,
    /// REG_ICASE at compile time — bracket ranges are scanned in
    /// toupper space, matching glibc's case-folded regcomp.
    icase: bool,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.s.get(self.i).copied()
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
            if c == '|' || (c == ')' && self.depth > 0) {
                break;
            }
            items.push(self.parse_rep());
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
                    // glibc interval syntax: {n}, {n,}, {n,m}, {,m}, {,}
                    // ({,m} == {0,m}, {,} == {0,unbounded}).
                    let content_start = self.i;
                    while self.peek().is_some_and(|c| c != '}') {
                        self.i += 1;
                    }
                    if self.peek() != Some('}') {
                        self.i = save;
                        break;
                    }
                    let content: String = self.s[content_start..self.i].iter().collect();
                    self.i += 1; // consume '}'
                    let parts: Vec<&str> = content.split(',').collect();
                    let digits = |s: &str| !s.is_empty() && s.chars().all(|d| d.is_ascii_digit());
                    let valid_shape =
                        parts.len() <= 2 && parts.iter().all(|p| p.is_empty() || digits(p));
                    let too_big = parts
                        .iter()
                        .any(|p| !p.is_empty() && p.parse::<u64>().unwrap_or(u64::MAX) > 32767);
                    if !valid_shape
                        || too_big
                        || (parts.len() == 1 && parts[0].is_empty())
                        || (parts.len() == 2
                            && !parts[0].is_empty()
                            && !parts[1].is_empty()
                            && parts[0].parse::<u64>().unwrap_or(u64::MAX)
                                > parts[1].parse::<u64>().unwrap_or(0))
                    {
                        // Invalid interval — lenient mode treats '{'
                        // literally (compile() rejects these upstream).
                        self.i = save;
                        break;
                    }
                    let lo: u64 = if parts[0].is_empty() {
                        0
                    } else {
                        parts[0].parse().unwrap_or(u64::MAX)
                    };
                    let (lo, hi) = if parts.len() == 1 {
                        (lo, lo)
                    } else if parts[1].is_empty() {
                        (lo, u64::MAX)
                    } else {
                        (lo, parts[1].parse::<u64>().unwrap_or(u64::MAX))
                    };
                    (
                        lo.min(u32::MAX as u64) as u32,
                        hi.min(u32::MAX as u64) as u32,
                    )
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
                self.depth += 1;
                let inner = self.parse_alt();
                if self.peek() == Some(')') {
                    self.i += 1;
                    self.depth -= 1;
                }
                inner
            }
            Some('[') => self.parse_class(),
            Some('.') => Ast::Any,
            // glibc regcomp treats ^ and $ as anchors anywhere in the
            // pattern, not just at the edges.
            Some('^') => Ast::Bol,
            Some('$') => Ast::Eol,
            Some('\\') => match self.bump() {
                Some(c) => Ast::Char(c),
                None => Ast::Char('\\'),
            },
            Some(c) => Ast::Char(c),
            None => Ast::Seq(Vec::new()),
        }
    }

    fn parse_class(&mut self) -> Ast {
        // self.i is just past the '[' — scan_class wants its index.
        match scan_class(&self.s, self.i - 1, self.icase) {
            Ok(scan) => {
                self.i = scan.end;
                Ast::Class {
                    neg: scan.neg,
                    items: scan.items,
                }
            }
            Err(_) => {
                // Lenient fallback for patterns compile() rejects:
                // upstream regcomp fails outright, so the class
                // matches nothing.
                let mut j = self.i;
                if self.s.get(j) == Some(&'^') {
                    j += 1;
                }
                while let Some(&c) = self.s.get(j) {
                    if c == ']' && j > self.i {
                        j += 1;
                        break;
                    }
                    j += 1;
                }
                self.i = j;
                Ast::Class {
                    neg: false,
                    items: Vec::new(),
                }
            }
        }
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
    ///
    /// `icase` is the compile-time REG_ICASE flag: under it glibc
    /// scans bracket ranges in toupper space (`[A-z]` excludes the
    /// punctuation between 'Z' and 'a', and `toupper(lo) >
    /// toupper(hi)` is ERANGE).
    pub fn new(pattern: &str, icase: bool) -> Self {
        let mut p = Parser {
            s: pattern.chars().collect(),
            i: 0,
            depth: 0,
            icase,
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
    Ere::new(pattern, opts.icase).is_match(text, opts)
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
                // REG_ICASE compares in toupper space: fold the input
                // char and each range bound, so e.g. [A-z] covers only
                // A-Z/a-z and [a-\] is the range A-\.
                let cc = if opts.icase {
                    c.to_ascii_uppercase()
                } else {
                    c
                };
                let mut hit = items.iter().any(|(lo, hi)| {
                    let (lo, hi) = if opts.icase {
                        (lo.to_ascii_uppercase(), hi.to_ascii_uppercase())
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

// --- regcomp(REG_EXTENDED) validation --------------------------------------
//
// glibc `regcomp` diagnostics, ported for the pattern forms apt feeds it.
// Error strings match `regerror` output verbatim.

pub const ERR_BADPAT: &str = "Invalid regular expression";
pub const ERR_EBRACK: &str = "Unmatched [, [^, [:, [., or [=";
pub const ERR_ECOLLATE: &str = "Invalid collation character";
pub const ERR_ECTYPE: &str = "Invalid character class name";
pub const ERR_EESCAPE: &str = "Trailing backslash";
pub const ERR_ESUBREG: &str = "Invalid back reference";
pub const ERR_EPAREN: &str = "Unmatched ( or \\(";
pub const ERR_EBRACE: &str = "Unmatched \\{";
pub const ERR_BADBR: &str = "Invalid content of \\{\\}";
pub const ERR_ERANGE: &str = "Invalid range end";
pub const ERR_ESPACE: &str = "Memory exhausted";
pub const ERR_BADRPT: &str = "Invalid preceding regular expression";
pub const ERR_EEND: &str = "Premature end of regular expression";
pub const ERR_ESIZE: &str = "Regular expression too big";
pub const ERR_ERPAREN: &str = "Unmatched ) or \\)";

/// Validate `pattern` as a POSIX ERE (the `regcomp(REG_EXTENDED)`
/// subset). `icase` is the REG_ICASE flag — it changes bracket-range
/// validation (toupper-space comparison). Returns the `regerror`
/// message on failure.
pub fn validate(pattern: &str, icase: bool) -> Result<(), &'static str> {
    let c: Vec<char> = pattern.chars().collect();
    let n = c.len();
    let mut i = 0usize;
    let mut depth = 0usize;
    // Whether the previous token is a repeatable atom.
    let mut atom = false;
    while i < n {
        match c[i] {
            '\\' => {
                if i + 1 >= n {
                    return Err(ERR_EESCAPE);
                }
                i += 2;
                atom = true;
            }
            '(' => {
                depth += 1;
                i += 1;
                atom = false;
            }
            ')' => {
                // Unmatched ')' is a literal in glibc ERE.
                if depth > 0 {
                    depth = depth.saturating_sub(1);
                }
                i += 1;
                atom = true;
            }
            '|' | '^' | '$' => {
                // ^ and $ are anchors anywhere in glibc ERE.
                i += 1;
                atom = false;
            }
            '*' | '+' | '?' => {
                if !atom {
                    return Err(ERR_BADRPT);
                }
                i += 1;
            }
            '{' => {
                if !atom {
                    return Err(ERR_BADRPT);
                }
                let mut k = i + 1;
                while k < n && c[k] != '}' {
                    k += 1;
                }
                if k >= n {
                    return Err(ERR_EBRACE);
                }
                let content: String = c[i + 1..k].iter().collect();
                let parts: Vec<&str> = content.split(',').collect();
                let shape_ok = parts.len() <= 2
                    && parts
                        .iter()
                        .all(|p| p.is_empty() || p.chars().all(|d| d.is_ascii_digit()));
                if !shape_ok || (parts.len() == 1 && parts[0].is_empty()) {
                    return Err(ERR_BADBR);
                }
                let num = |s: &str| -> u64 { s.parse().unwrap_or(u64::MAX) };
                let lo = if parts[0].is_empty() {
                    0
                } else {
                    num(parts[0])
                };
                let hi = if parts.len() == 1 {
                    lo
                } else if parts[1].is_empty() {
                    u64::MAX
                } else {
                    num(parts[1])
                };
                if parts.len() == 2 && !parts[1].is_empty() && lo > hi {
                    return Err(ERR_BADBR);
                }
                // RE_DUP_MAX is 32767; an unbounded hi is u64::MAX.
                if lo > 32767 || (hi != u64::MAX && hi > 32767) {
                    return Err(ERR_ESIZE);
                }
                i = k + 1;
            }
            '[' => {
                i = validate_class(&c, i, icase)?;
                atom = true;
            }
            _ => {
                i += 1;
                atom = true;
            }
        }
    }
    if depth > 0 {
        return Err(ERR_EPAREN);
    }
    Ok(())
}

/// Result of scanning a `[...]` bracket expression.
struct ClassScan {
    neg: bool,
    /// Inclusive char ranges; POSIX classes are pre-expanded.
    items: Vec<(char, char)>,
    /// Index just past the closing ']'.
    end: usize,
}

/// One element inside a bracket expression.
enum ClassElem {
    /// Rangeable single char (plain char or single-char `[.x.]`
    /// collating symbol).
    Ch(char),
    /// Non-rangeable member set (`[:name:]` class or `[=x=]`
    /// equivalence class).
    Set(Vec<(char, char)>),
}

/// ASCII ranges for a POSIX `[:name:]` class (C locale).
fn posix_class_ranges(name: &str) -> Option<&'static [(char, char)]> {
    Some(match name {
        "alnum" => &[('0', '9'), ('A', 'Z'), ('a', 'z')],
        "alpha" => &[('A', 'Z'), ('a', 'z')],
        "blank" => &[('\t', '\t'), (' ', ' ')],
        "cntrl" => &[('\0', '\u{1f}'), ('\u{7f}', '\u{7f}')],
        "digit" => &[('0', '9')],
        "graph" => &[('!', '~')],
        "lower" => &[('a', 'z')],
        "print" => &[(' ', '~')],
        "punct" => &[('!', '/'), (':', '@'), ('[', '`'), ('{', '~')],
        "space" => &[('\t', '\r'), (' ', ' ')],
        "upper" => &[('A', 'Z')],
        "xdigit" => &[('0', '9'), ('A', 'F'), ('a', 'f')],
        _ => return None,
    })
}

/// Parse one bracket-expression element at `c[*j]`, advancing `*j`.
/// `[` followed by `:`/`.`/`=` opens a named element; anything else —
/// including `\`, which is a literal char in POSIX ERE bracket
/// expressions — is a single char.
fn class_element(c: &[char], j: &mut usize) -> Result<ClassElem, &'static str> {
    let n = c.len();
    let i = *j;
    if c[i] == '[' && i + 1 < n && matches!(c[i + 1], ':' | '.' | '=') {
        let kind = c[i + 1];
        let mut k = i + 2;
        let mut found = None;
        while k + 1 < n {
            if c[k] == kind && c[k + 1] == ']' {
                found = Some(k);
                break;
            }
            k += 1;
        }
        let Some(k) = found else {
            return Err(ERR_EBRACK);
        };
        let name: String = c[i + 2..k].iter().collect();
        *j = k + 2;
        return match kind {
            ':' => {
                let ranges = posix_class_ranges(&name).ok_or(ERR_ECTYPE)?;
                Ok(ClassElem::Set(ranges.to_vec()))
            }
            '.' => {
                let mut it = name.chars();
                match (it.next(), it.next()) {
                    (Some(ch), None) => Ok(ClassElem::Ch(ch)),
                    _ => Err(ERR_ECOLLATE),
                }
            }
            _ => {
                let mut it = name.chars();
                match (it.next(), it.next()) {
                    (Some(ch), None) => Ok(ClassElem::Set(vec![(ch, ch)])),
                    _ => Err(ERR_ECOLLATE),
                }
            }
        };
    }
    let ch = c[i];
    *j = i + 1;
    Ok(ClassElem::Ch(ch))
}

/// Scan a `[...]` bracket expression starting at `c[i] == '['`,
/// following glibc `parse_bracket_exp`: `\` is literal, a leading
/// `]` is a literal char, `-` is a range operator except as the
/// first element or immediately before `]`, and class/equivalence
/// elements cannot be range endpoints.
fn scan_class(c: &[char], i: usize, icase: bool) -> Result<ClassScan, &'static str> {
    let n = c.len();
    let mut j = i + 1;
    if j >= n {
        // glibc quirk: a bare '[' (or '[^') at end of pattern is
        // REG_BADPAT, not REG_EBRACK.
        return Err(ERR_BADPAT);
    }
    let mut neg = false;
    if c[j] == '^' {
        neg = true;
        j += 1;
        if j >= n {
            return Err(ERR_BADPAT);
        }
    }
    let mut items: Vec<(char, char)> = Vec::new();
    let mut elems = 0usize;
    loop {
        if j >= n {
            return Err(ERR_EBRACK);
        }
        if c[j] == ']' && elems > 0 {
            return Ok(ClassScan {
                neg,
                items,
                end: j + 1,
            });
        }
        let elem = class_element(c, &mut j)?;
        elems += 1;
        // A '-' element is only valid as the first element or
        // immediately before the closing ']'.
        if let ClassElem::Ch('-') = elem {
            if elems > 1 && (j >= n || c[j] != ']') {
                return Err(ERR_ERANGE);
            }
        }
        // `x-y` range — only plain chars may start one. A '-' here
        // is the range operator: '-' at end-of-pattern is EBRACK
        // (glibc hits END_OF_RE while peeking the range endpoint),
        // '-' before ']' stays literal for the next iteration.
        if let ClassElem::Ch(lo) = elem {
            if j < n && c[j] == '-' {
                if j + 1 >= n {
                    return Err(ERR_EBRACK);
                }
                if c[j + 1] != ']' {
                    j += 1; // consume '-'
                    let end_elem = class_element(c, &mut j)?;
                    let hi = match end_elem {
                        ClassElem::Ch(h) => h,
                        ClassElem::Set(_) => return Err(ERR_ERANGE),
                    };
                    // REG_ICASE validates ranges in toupper space;
                    // items stay literal — the matcher folds.
                    let (flo, fhi) = if icase {
                        (lo.to_ascii_uppercase(), hi.to_ascii_uppercase())
                    } else {
                        (lo, hi)
                    };
                    if flo > fhi {
                        return Err(ERR_ERANGE);
                    }
                    items.push((lo, hi));
                    continue;
                }
            }
        }
        match elem {
            ClassElem::Ch(ch) => items.push((ch, ch)),
            ClassElem::Set(r) => items.extend(r.iter().copied()),
        }
    }
}

/// Validate a `[...]` bracket expression starting at `c[i] == '['`;
/// returns the index just past the closing `]`.
fn validate_class(c: &[char], i: usize, icase: bool) -> Result<usize, &'static str> {
    scan_class(c, i, icase).map(|scan| scan.end)
}

impl Ere {
    /// regcomp + regexec — returns the `regerror` text when the
    /// pattern does not compile. `icase` is the REG_ICASE flag.
    pub fn compile(pattern: &str, icase: bool) -> Result<Ere, &'static str> {
        validate(pattern, icase)?;
        Ok(Ere::new(pattern, icase))
    }
}

/// `pkgVersionMatch::ExpressionMatches` ERE arm: strict regcomp
/// (REG_EXTENDED|REG_ICASE); a pattern that fails to compile warns
/// and never matches.
pub fn expression_match(pattern: &str, text: &str, opts: EreOpts) -> bool {
    match Ere::compile(pattern, opts.icase) {
        Ok(e) => e.is_match(text, opts),
        Err(_) => {
            crate::err::warning(format!("Invalid regular expression: {pattern}"));
            false
        }
    }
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
        // `\` is literal inside brackets: non-icase [a\-z] is
        // {a} ∪ [\–z].
        let noicase = EreOpts {
            icase: false,
            newline_anchors: false,
        };
        assert!(is_match("[a\\-z]", "m", noicase));
        assert!(is_match("[a\\-z]", "]", noicase));
        assert!(is_match("[a\\-z]", "\\", noicase));
        assert!(!is_match("[a\\-z]", "5", noicase));
        assert!(!is_match("[a\\-z]", "-", noicase));
        // []-a] is the range ]–a (non-icase).
        assert!(is_match("[]-a]", "_", noicase));
        assert!(!is_match("[]-a]", "b", noicase));
        // POSIX classes inside brackets (REG_ICASE folds upper/lower
        // to alpha).
        assert!(m("[[:digit:]]", "5"));
        assert!(!m("[[:digit:]]", "a"));
        assert!(m("[[:upper:]]", "A"));
        assert!(m("[[:upper:]]", "a")); // icase → alpha
        assert!(!is_match("[[:upper:]]", "a", noicase));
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

    #[test]
    fn glibc_regcomp_errors() {
        // (pattern, expected regerror or None) — verified against
        // glibc regcomp(REG_EXTENDED|REG_ICASE|REG_NOSUB).
        let cases: &[(&str, Option<&str>)] = &[
            ("(", Some("Unmatched ( or \\(")),
            (")", None),
            ("a)", None),
            ("(a", Some("Unmatched ( or \\(")),
            ("[", Some("Invalid regular expression")),
            ("a[", Some("Invalid regular expression")),
            ("[]", Some("Unmatched [, [^, [:, [., or [=")),
            ("[^]", Some("Unmatched [, [^, [:, [., or [=")),
            ("[a-", Some("Unmatched [, [^, [:, [., or [=")),
            ("a{", Some("Unmatched \\{")),
            ("a{1", Some("Unmatched \\{")),
            ("a{1,", Some("Unmatched \\{")),
            ("a{,2}", None),
            ("a{2,1}", Some("Invalid content of \\{\\}")),
            ("*a", Some("Invalid preceding regular expression")),
            ("+a", Some("Invalid preceding regular expression")),
            ("?a", Some("Invalid preceding regular expression")),
            ("{1}a", Some("Invalid preceding regular expression")),
            ("a**", None),
            ("a\\", Some("Trailing backslash")),
            ("a{100000000000}", Some("Regular expression too big")),
            ("[[:foo:]]", Some("Invalid character class name")),
            ("[z-a]", Some("Invalid range end")),
            ("a|", None),
            ("|a", None),
            ("()", None),
            ("(a|)", None),
            ("{", Some("Invalid preceding regular expression")),
            ("}", None),
            ("a{1}x", None),
            ("^*a", Some("Invalid preceding regular expression")),
            ("$+a", Some("Invalid preceding regular expression")),
            ("a$*", Some("Invalid preceding regular expression")),
            ("\\(", None),
            ("\\[", None),
            ("[.", Some("Unmatched [, [^, [:, [., or [=")),
            ("[=", Some("Unmatched [, [^, [:, [., or [=")),
            ("[[:alpha:]]", None),
            ("a{1,2,3}", Some("Invalid content of \\{\\}")),
            ("{2}", Some("Invalid preceding regular expression")),
            ("a{0}", None),
            ("a{0,}", None),
            ("a{01}", None),
            ("a{1,0}", Some("Invalid content of \\{\\}")),
            ("a{,x}", Some("Invalid content of \\{\\}")),
            ("a{xy}", Some("Invalid content of \\{\\}")),
            ("a{}", Some("Invalid content of \\{\\}")),
            ("a{,}", None),
            ("{,2}a", Some("Invalid preceding regular expression")),
            ("a{,", Some("Unmatched \\{")),
            ("a{2x}", Some("Invalid content of \\{\\}")),
            ("a{2x", Some("Unmatched \\{")),
            ("a{ 2}", Some("Invalid content of \\{\\}")),
            ("a{2 }", Some("Invalid content of \\{\\}")),
            ("a{+2}", Some("Invalid content of \\{\\}")),
            ("a{2,}", None),
            ("a{,1}", None),
            ("a{01,02}", None),
            ("a{32767}", None),
            ("a{32768}", Some("Regular expression too big")),
            ("a{1,32768}", Some("Regular expression too big")),
            ("a{32768,}", Some("Regular expression too big")),
            ("[a", Some("Unmatched [, [^, [:, [., or [=")),
            ("[a]", None),
            ("[^", Some("Invalid regular expression")),
            ("[^a", Some("Unmatched [, [^, [:, [., or [=")),
            ("[]a]", None),
            ("[!]a]", None),
            ("[a!]", None),
            ("[[:space:]]", None),
            ("[[:upper:]]", None),
            ("[[:^alpha:]]", Some("Invalid character class name")),
            ("[[:alpha:]", Some("Unmatched [, [^, [:, [., or [=")),
            ("[a-z-A]", Some("Invalid range end")),
            ("[--0]", None),
            ("[+--]", None),
            ("\\{", None),
            ("a\\{", None),
            ("\\{2\\}", None),
            ("(a", Some("Unmatched ( or \\(")),
            ("(a))", None),
            ("((a)", Some("Unmatched ( or \\(")),
            ("a(b)c", None),
            ("|", None),
            ("||", None),
            ("a||b", None),
            ("(|a)", None),
            ("(a|b)", None),
            ("a{1,2}b{3}", None),
            ("x{99999}", Some("Regular expression too big")),
            ("x{32767}y", None),
            ("[\\]]", None),
            ("[^\\]]", None),
            ("[[]]", None),
            ("[]]", None),
            ("[\\[]", None),
            ("a$*b", Some("Invalid preceding regular expression")),
            ("a$b", None),
            ("a^*", Some("Invalid preceding regular expression")),
            ("a^b", None),
            ("()*", None),
            ("(a)*", None),
            ("a*{2}", None),
            ("a+{2}", None),
            ("a?{2}", None),
            ("a{2}*", None),
            ("[a]*{2}", None),
            ("(*", Some("Invalid preceding regular expression")),
            ("([", Some("Invalid regular expression")),
            ("({", Some("Invalid preceding regular expression")),
            ("a{2}(", Some("Unmatched ( or \\(")),
            ("(a{", Some("Unmatched \\{")),
            ("[[]*", None),
            ("a)b", None),
            ("(a)b", None),
            ("\\(*", None),
            ("\\)*", None),
            ("x{,}", None),
            ("{,2}", Some("Invalid preceding regular expression")),
            ("a{,2}x", None),
            ("[.a.]", None),
            ("[=a=]", None),
            ("[.ch.]", None),
            ("[=ch=]", None),
            ("[[:digit:]a-z]", None),
            ("[^]a-c]", None),
            ("[a-]", None),
            ("[-a]", None),
            ("[--]", None),
            ("[a-b-d]", Some("Invalid range end")),
            ("[b-a]", Some("Invalid range end")),
            ("[\\d]", None),
            ("[\\w]", None),
            ("[\\]]x", None),
            ("[a\\]b]", None),
            // Bracket-expression edges, verified against glibc
            // regcomp(REG_EXTENDED|REG_ICASE|REG_NOSUB): `\` is a
            // literal char inside brackets (no
            // RE_BACKSLASH_ESCAPE_IN_LISTS), a leading `]` is
            // literal, `-` is a range operator except as the first
            // element or immediately before `]`, class/equivalence
            // elements cannot be range endpoints, and range
            // validity compares toupper-folded bounds.
            ("[a\\-z]", Some("Invalid range end")), // range \–Z inverts
            ("[\\-a]", Some("Invalid range end")),
            ("[]-a]", Some("Invalid range end")), // ] > A
            ("[^]a]", None),
            ("[a-b-c]", Some("Invalid range end")),
            ("[a-b-]", None),
            ("[a--]", Some("Invalid range end")),
            ("[---]", None),
            ("[---a]", None),
            ("[--a]", None),
            ("[-a-b]", None),
            ("[+--]", None),
            ("[\\\\-a]", Some("Invalid range end")), // \\-a → \–A inverts
            ("[a\\\\]b]", None),                     // class {a,\} then literal "b]"
            ("[[.a.]]", None),
            ("[[=a=]]", None),
            ("[[.ch.]]", Some("Invalid collation character")),
            ("[[=ch=]]", Some("Invalid collation character")),
            ("[[..]]", Some("Invalid collation character")),
            ("[[==]]", Some("Invalid collation character")),
            ("[[.a.]-z]", None),
            ("[[.b.]-a]", Some("Invalid range end")),
            ("[[=a=]-z]", Some("Invalid range end")),
            ("[a-[.b.]]", None),
            ("[a-[=b=]]", Some("Invalid range end")),
            ("[a-[:digit:]]", Some("Invalid range end")),
            ("[[:digit:]-z]", Some("Invalid range end")),
            ("[[:digit:]-]", None),
            ("[[:alpha:]x]", None),
            ("[a-b[:digit:]]", None),
            ("[-[:digit:]]", None),
            ("[[:]:]", Some("Invalid character class name")),
            ("[a-\\\\]", None), // a–\ is A–\ under icase
            ("[a-b-\\\\-d]", Some("Invalid range end")),
            // icase range-folding edges
            ("[A-z]", None),
            ("[Z-a]", Some("Invalid range end")),
            ("[a-A]", None),
            ("[A-a]", None),
            ("[a-`]", None),
            ("[_-z]", Some("Invalid range end")),
            ("[a-zA-Z]", None),
            ("a{32767,32768}", Some("Regular expression too big")),
            ("a{32768,32767}", Some("Invalid content of \\{\\}")),
            ("a{,32768}", Some("Regular expression too big")),
            ("a{40000}", Some("Regular expression too big")),
            ("a{1,40000}", Some("Regular expression too big")),
            ("{40000}", Some("Invalid preceding regular expression")),
            ("a{40000,1}", Some("Invalid content of \\{\\}")),
        ];
        for (pat, want) in cases {
            let want = want.map_or(Ok(()), Err);
            assert_eq!(
                validate(pat, true),
                want,
                "pattern {pat:?}: got {:?}, want {want:?}",
                validate(pat, true)
            );
        }
    }

    #[test]
    fn icase_bracket_ranges() {
        // REG_ICASE compares bracket ranges in toupper space:
        // [A-z] covers only A-Z/a-z (the [,\,],^,_,` gap is excluded)
        // while non-icase treats it as the literal range.
        assert!(m("[A-z]", "a"));
        assert!(m("[A-z]", "A"));
        assert!(!m("[A-z]", "["));
        assert!(!m("[A-z]", "`"));
        assert!(!m("[A-z]", "{"));
        assert!(is_match(
            "[A-z]",
            "[",
            EreOpts {
                icase: false,
                newline_anchors: false
            }
        ));
        // [a-\] is valid only under icase (A–\ in toupper space) and
        // matches letters whose uppercase lands in A–\.
        let e = Ere::compile("[a-\\]", true).unwrap();
        assert!(e.is_match(
            "b",
            EreOpts {
                icase: true,
                newline_anchors: false
            }
        ));
        assert!(e.is_match(
            "A",
            EreOpts {
                icase: true,
                newline_anchors: false
            }
        ));
        assert!(!e.is_match(
            "9",
            EreOpts {
                icase: true,
                newline_anchors: false
            }
        ));
    }
}
