//! Progress display — a port of `apt-pkg/contrib/progress.{h,cc}`
//! (`OpProgress` + `OpTextProgress`).
//!
//! The generator and driver report through a thread-local current
//! progress object, mirroring the `OpProgress *` pointers upstream.

use std::cell::RefCell;
use std::io::Write;
use std::time::Instant;

use crate::config::Config;
use crate::err;

/// `OpProgress` base state.
pub struct OpProgress {
    pub current: u64,
    pub total: u64,
    pub size: u64,
    pub sub_total: u64,
    last_percent: f64,
    pub percent: f64,
    pub op: String,
    pub sub_op: String,
    last_op: String,
    last_sub_op: String,
    major_change: bool,
    last_time: Option<Instant>,
}

impl Default for OpProgress {
    fn default() -> Self {
        Self::new()
    }
}

impl OpProgress {
    pub fn new() -> Self {
        OpProgress {
            current: 0,
            total: 0,
            size: 0,
            sub_total: 1,
            last_percent: 0.0,
            percent: 0.0,
            op: String::new(),
            sub_op: String::new(),
            last_op: String::new(),
            last_sub_op: String::new(),
            major_change: false,
            last_time: None,
        }
    }

    /// `OpProgress::Progress` — sub progress with no state change.
    pub fn progress(&mut self, cur: u64) {
        self.percent = if self.total == 0 || self.size == 0 || self.sub_total == 0 {
            0.0
        } else {
            (self.current as f64 + cur as f64 / self.sub_total as f64 * self.size as f64) * 100.0
                / self.total as f64
        };
    }

    /// `OpProgress::OverallProgress`.
    pub fn overall_progress(&mut self, current: u64, total: u64, size: u64, op: &str) {
        self.current = current;
        self.total = total;
        self.size = size;
        self.op = op.to_string();
        self.sub_op.clear();
        self.percent = if total == 0 {
            0.0
        } else {
            current as f64 * 100.0 / total as f64
        };
    }

    /// `OpProgress::CheckChange` — display throttling.
    fn check_change(&mut self, interval: f64, absolute: bool) -> bool {
        if absolute {
            return true;
        }
        if self.op != self.last_op {
            self.major_change = true;
            self.last_op = self.op.clone();
            return true;
        }
        self.major_change = false;
        if self.sub_op != self.last_sub_op {
            self.last_sub_op = self.sub_op.clone();
            return true;
        }
        if self.last_percent.round() == self.percent.round() {
            return false;
        }
        self.last_percent = self.percent;
        if interval == 0.0 {
            return false;
        }
        let now = Instant::now();
        let delta = match self.last_time {
            Some(t) => now.duration_since(t).as_secs_f64(),
            None => f64::INFINITY,
        };
        if delta < interval {
            return false;
        }
        self.last_time = Some(now);
        true
    }
}

/// `OpTextProgress` — the \r-based text spinner.
pub struct OpTextProgress {
    base: OpProgress,
    cfg: Config,
    no_update: bool,
    no_display: bool,
    last_len: usize,
    old_op: String,
}

thread_local! {
    static CURRENT: RefCell<Option<OpTextProgress>> = const { RefCell::new(None) };
}

/// Install the active text progress (called once by the driver).
pub fn install(cfg: &Config) {
    let quiet = cfg.find_i("quiet", 0);
    let p = OpTextProgress {
        base: OpProgress::new(),
        cfg: cfg.clone(),
        no_update: quiet >= 1 || cfg.find_b("quiet::NoUpdate", false),
        no_display: quiet >= 2 || cfg.find_b("quiet::NoProgress", false),
        last_len: 0,
        old_op: String::new(),
    };
    CURRENT.with(|c| *c.borrow_mut() = Some(p));
}

/// Clear the thread-local (end of command).
pub fn clear() {
    CURRENT.with(|c| *c.borrow_mut() = None);
}

fn with_progress<F: FnOnce(&mut OpTextProgress)>(f: F) {
    CURRENT.with(|c| {
        if let Some(p) = c.borrow_mut().as_mut() {
            f(p);
        }
    });
}

/// `Progress->OverallProgress(...)`.
pub fn overall_progress(current: u64, total: u64, size: u64, op: &str) {
    with_progress(|p| {
        p.base.overall_progress(current, total, size, op);
        p.update_text();
    });
}

/// `Progress->SubProgress(SubTotal, Op)` — the `Percent=-1` form used
/// by SelectFile (`this->Percent = Current*100/Total`).
pub fn sub_progress(sub_total: u64, op: &str) {
    with_progress(|p| {
        p.base.sub_total = sub_total;
        if !op.is_empty() {
            p.base.sub_op = op.to_string();
        }
        p.base.percent = if p.base.total == 0 {
            0.0
        } else {
            p.base.current as f64 * 100.0 / p.base.total as f64
        };
        p.update_text();
    });
}

/// `Progress->SubProgress(SubTotal, Op, Percent)` — fractional form.
pub fn sub_progress_pct(sub_total: u64, op: &str, percent: f64) {
    with_progress(|p| {
        p.base.sub_total = sub_total;
        if !op.is_empty() {
            p.base.sub_op = op.to_string();
        }
        p.base.percent = if p.base.total == 0 || percent == 0.0 {
            0.0
        } else if percent != -1.0 {
            p.base.current = (p.base.current as f64
                + p.base.size as f64 * percent / sub_total.max(1) as f64)
                as u64;
            p.base.current as f64
        } else {
            p.base.current as f64 * 100.0 / p.base.total as f64
        };
        p.update_text();
    });
}

/// `Progress->Progress(Cur)`.
pub fn progress(cur: u64) {
    with_progress(|p| {
        p.base.progress(cur);
        p.update_text();
    });
}

/// `Progress->Done()`.
pub fn done() {
    with_progress(|p| p.done_inner());
}

impl OpTextProgress {
    /// `APT::Internal::OpProgress::EraseLines` default
    /// `APT::Output-Version >= 30`.
    fn erase_lines(&self) -> bool {
        self.cfg.find_b(
            "APT::Internal::OpProgress::EraseLines",
            self.cfg.find_i("APT::Output-Version", 0) >= 30,
        )
    }

    fn absolute(&self) -> bool {
        self.cfg
            .find_b("APT::Internal::OpProgress::Absolute", false)
    }

    /// `OpTextProgress::Update`.
    fn update_text(&mut self) {
        if !self.base.check_change(0.7, self.absolute()) {
            return;
        }
        let mut out = std::io::stdout().lock();
        if self.no_update {
            if self.base.major_change && !self.no_display {
                if !self.old_op.is_empty() {
                    let _ = writeln!(out);
                }
                self.old_op = "a".to_string();
                let _ = write!(out, "{}...", self.base.op);
                let _ = out.flush();
            }
            return;
        }
        let erase = self.erase_lines();
        // Erase the old text and 'log' the event
        if self.base.major_change && !self.old_op.is_empty() {
            let s = format!("\r{}", self.old_op);
            self.write_str(&mut out, &s);
            if erase {
                let _ = writeln!(out);
            }
        }
        let s = if self.absolute() && self.base.total != u64::MAX {
            format!(
                "\r{}... {}/{}s",
                self.base.op, self.base.current, self.base.total
            )
        } else if self.absolute() {
            format!("\r{}... {}s", self.base.op, self.base.current)
        } else {
            format!("\r{}... {}%", self.base.op, self.base.percent as u32)
        };
        self.write_str(&mut out, &s);
        self.old_op = self.base.op.clone();
    }

    /// `OpTextProgress::Write` — print S, pad with spaces to LastLen,
    /// then '\r' and flush.
    fn write_str(&mut self, out: &mut impl Write, s: &str) {
        let _ = write!(out, "{s}");
        for _ in s.len()..self.last_len {
            let _ = write!(out, " ");
        }
        let _ = write!(out, "\r");
        let _ = out.flush();
        self.last_len = s.len();
    }

    /// `OpTextProgress::Done`.
    fn done_inner(&mut self) {
        let mut out = std::io::stdout().lock();
        if !self.no_update && !self.old_op.is_empty() {
            let s = if err::pending_error() {
                format!("\r{}... Error!", self.old_op)
            } else if !self.erase_lines() {
                format!("\r{}... Done", self.old_op)
            } else {
                String::new()
            };
            if !s.is_empty() {
                self.write_str(&mut out, &s);
            }
            if err::pending_error() || !self.erase_lines() {
                let _ = writeln!(out);
            }
            self.old_op.clear();
        }
        if self.no_update && !self.no_display && !self.old_op.is_empty() {
            self.old_op.clear();
            let _ = writeln!(out);
        }
    }
}
