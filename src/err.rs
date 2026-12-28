//! `contrib/error.cc` — the `GlobalError` message queue.
//!
//! apt queues all `_error->Error/Warning/Notice/...` messages and dumps
//! them at the end of the command (`DispatchCommandLine` →
//! `DumpErrors`), rather than printing eagerly. `PushToStack` /
//! `RevertToStack` / `MergeWithStack` provide scoped suppression used by
//! the cache-validity probe and the release-file parse.

use std::cell::RefCell;
use std::io::Write;

/// `GlobalError::MsgType` values (higher = more severe).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum MsgType {
    Debug = 0,
    Audit = 5,
    Notice = 10,
    Warning = 20,
    Error = 30,
    Fatal = 40,
}

struct Item {
    ty: MsgType,
    text: String,
}

thread_local! {
    static ERROR: RefCell<ErrorState> = RefCell::new(ErrorState::default());
}

#[derive(Default)]
struct ErrorState {
    messages: Vec<Item>,
    /// `PendingFlag` — set by ERROR/FATAL inserts.
    pending: bool,
    stacks: Vec<(Vec<Item>, bool)>,
}

fn with<R>(f: impl FnOnce(&mut ErrorState) -> R) -> R {
    ERROR.with(|e| f(&mut e.borrow_mut()))
}

/// `GlobalError::Insert` — queue a message of the given severity.
/// ERROR and FATAL set the pending flag.
pub fn insert(ty: MsgType, text: String) {
    with(|s| {
        if ty >= MsgType::Error {
            s.pending = true;
        }
        // FATAL and DEBUG print to clog immediately upstream; nothing in
        // the gencaches path emits them, but keep parity cheaply.
        if ty == MsgType::Fatal {
            let _ = writeln!(std::io::stderr(), "E: {text}");
        }
        s.messages.push(Item { ty, text });
    });
}

/// `_error->Error(...)`.
pub fn error(text: String) {
    insert(MsgType::Error, text);
}

/// `_error->Warning(...)` / `WarningE` (errno variant appends
/// `: <strerror>` upstream; callers format it themselves here).
pub fn warning(text: String) {
    insert(MsgType::Warning, text);
}

/// `_error->Notice(...)`.
pub fn notice(text: String) {
    insert(MsgType::Notice, text);
}

/// `_error->Debug(...)` — printed instantly upstream.
pub fn debug(text: String) {
    insert(MsgType::Debug, text);
}

/// `GlobalError::PendingError()`.
pub fn pending_error() -> bool {
    with(|s| s.pending)
}

/// `GlobalError::empty(threshold)` — any queued message >= threshold.
pub fn has_messages_at_or_above(threshold: MsgType) -> bool {
    with(|s| s.messages.iter().any(|m| m.ty >= threshold))
}

/// `GlobalError::PushToStack` — save current queue, start fresh.
pub fn push_to_stack() {
    with(|s| {
        let saved = std::mem::take(&mut s.messages);
        let flag = std::mem::replace(&mut s.pending, false);
        s.stacks.push((saved, flag));
    });
}

/// `GlobalError::RevertToStack` — discard current queue, restore saved.
pub fn revert_to_stack() {
    with(|s| {
        if let Some((saved, flag)) = s.stacks.pop() {
            s.messages = saved;
            s.pending = flag;
        }
    });
}

/// `GlobalError::RevertToStack` variant that returns the discarded
/// messages instead of dropping them — for staged probes that must
/// replay errors only when the whole selector chain fails.
pub fn revert_to_stack_capture() -> Vec<(MsgType, String)> {
    with(|s| {
        let captured: Vec<(MsgType, String)> =
            s.messages.drain(..).map(|m| (m.ty, m.text)).collect();
        s.pending = false;
        if let Some((saved, flag)) = s.stacks.pop() {
            s.messages = saved;
            s.pending = flag;
        }
        captured
    })
}

/// `GlobalError::MergeWithStack` — restore saved messages to the FRONT
/// of the current queue (chronological order), OR-ing pending flags.
pub fn merge_with_stack() {
    with(|s| {
        if let Some((mut saved, flag)) = s.stacks.pop() {
            saved.append(&mut s.messages);
            s.messages = saved;
            s.pending |= flag;
        }
    });
}

/// `GlobalError::PopMessage` — remove and return the front message's
/// text; recomputes the pending flag (clears it when no ERROR/FATAL
/// remains).
pub fn pop_message() -> String {
    with(|s| {
        let Some(item) = s.messages.first() else {
            return String::new();
        };
        let text = item.text.clone();
        let was_error = item.ty >= MsgType::Error;
        s.messages.remove(0);
        if s.pending && was_error && !s.messages.iter().any(|m| m.ty >= MsgType::Error) {
            s.pending = false;
        }
        text
    })
}

/// `GlobalError::Discard`.
pub fn discard() {
    with(|s| {
        s.messages.clear();
        s.pending = false;
    });
}

/// `GlobalError::DumpErrors` — print queued messages with `E:`/`W:`/
/// `N:`/`A:`/`Debug:` prefixes (colors off), multi-line continuation
/// indented by three spaces, then clear everything.
pub fn dump_errors(threshold: MsgType) {
    let msgs: Vec<(MsgType, String)> = with(|s| {
        let out: Vec<_> = s
            .messages
            .iter()
            .filter(|m| m.ty >= threshold)
            .map(|m| (m.ty, m.text.clone()))
            .collect();
        s.messages.clear();
        s.pending = false;
        out
    });
    let mut err = std::io::stderr();
    for (ty, text) in msgs {
        let prefix = match ty {
            MsgType::Fatal | MsgType::Error => "E: ",
            MsgType::Warning => "W: ",
            MsgType::Notice => "N: ",
            MsgType::Audit => "A: ",
            MsgType::Debug => "Debug: ",
        };
        // `GlobalError::Item::operator<<` — `\n`/`\r` are line breaks,
        // runs of them collapse, continuation lines get a 3-space
        // indent, and a trailing break emits no empty continuation.
        let _ = write!(err, "{prefix}");
        let bytes = text.as_bytes();
        let n = bytes.len();
        let mut line_start = 0usize;
        let mut found_break = false;
        while let Some(rel) = text[line_start..].find(['\n', '\r']) {
            found_break = true;
            let line_end = line_start + rel;
            if line_start != 0 {
                let _ = writeln!(err);
                let _ = write!(err, "   ");
            }
            let _ = write!(err, "{}", &text[line_start..line_end]);
            let mut ls = line_end + 1;
            while ls < n && matches!(bytes[ls], b'\n' | b'\r') {
                ls += 1;
            }
            if ls >= n {
                line_start = usize::MAX;
                break;
            }
            line_start = ls;
        }
        if !found_break {
            let _ = write!(err, "{text}");
        } else if line_start != usize::MAX {
            let _ = writeln!(err);
            let _ = write!(err, "   {}", &text[line_start..]);
        }
        let _ = writeln!(err);
    }
    let _ = err.flush();
}

/// Test hook: clear all state.
#[cfg(test)]
pub fn reset() {
    with(|s| {
        s.messages.clear();
        s.pending = false;
        s.stacks.clear();
    });
}
