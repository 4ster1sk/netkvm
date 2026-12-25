//! Micro-batching coalescer for relative mouse motion.
//!
//! Physical mice emit many tiny `REL_X`/`REL_Y` events. Forwarding each one as
//! a separate network packet is wasteful, so deltas are accumulated with
//! saturating `i16` arithmetic and flushed after a configurable window
//! (default 2 ms) or immediately before a non-motion event.

use std::time::{Duration, Instant};

/// Accumulated relative mouse movement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MouseDelta {
    pub dx: i16,
    pub dy: i16,
}

/// Default coalescing window in milliseconds.
pub const DEFAULT_WINDOW_MS: u8 = 2;

/// Mouse relative movement coalescer.
#[derive(Debug, Clone)]
pub struct MouseCoalescer {
    window: Duration,
    dx: i32,
    dy: i32,
    pending_since: Option<Instant>,
}

impl Default for MouseCoalescer {
    fn default() -> Self {
        Self::new(DEFAULT_WINDOW_MS)
    }
}

impl MouseCoalescer {
    /// Create a coalescer with a window in milliseconds.
    pub fn new(window_ms: u8) -> Self {
        Self::with_window(Duration::from_millis(window_ms as u64))
    }

    /// Create a coalescer with an explicit duration.
    pub fn with_window(window: Duration) -> Self {
        Self {
            window,
            dx: 0,
            dy: 0,
            pending_since: None,
        }
    }

    /// Configured coalescing window.
    pub fn window(&self) -> Duration {
        self.window
    }

    /// Return `true` if relative motion is waiting to be flushed.
    pub fn has_pending(&self) -> bool {
        self.pending_since.is_some()
    }

    /// Add a relative movement event at time `now`.
    ///
    /// Returns `Some` when the coalescing window has elapsed and the combined
    /// delta should be sent immediately. Call [`flush_if_due`] periodically to
    /// flush when no further motion arrives.
    ///
    /// [`flush_if_due`]: Self::flush_if_due
    pub fn push(&mut self, dx: i16, dy: i16, now: Instant) -> Option<MouseDelta> {
        if self.pending_since.is_none() {
            self.pending_since = Some(now);
        }
        self.dx = saturating_add_i16(self.dx, dx);
        self.dy = saturating_add_i16(self.dy, dy);

        if self.window.is_zero()
            || self
                .pending_since
                .is_some_and(|start| now.saturating_duration_since(start) >= self.window)
        {
            self.flush()
        } else {
            None
        }
    }

    /// Flush the accumulated delta if the coalescing window has elapsed.
    pub fn flush_if_due(&mut self, now: Instant) -> Option<MouseDelta> {
        match self.pending_since {
            Some(start) if now.saturating_duration_since(start) >= self.window => self.flush(),
            _ => None,
        }
    }

    /// Immediately flush accumulated motion (used before key/button/wheel
    /// events or when the target changes).
    pub fn flush(&mut self) -> Option<MouseDelta> {
        self.pending_since?;
        let delta = MouseDelta {
            dx: self.dx as i16,
            dy: self.dy as i16,
        };
        self.dx = 0;
        self.dy = 0;
        self.pending_since = None;
        Some(delta)
    }

    /// Discard any pending motion without emitting it.
    pub fn clear(&mut self) {
        self.dx = 0;
        self.dy = 0;
        self.pending_since = None;
    }
}

fn saturating_add_i16(acc: i32, delta: i16) -> i32 {
    acc.saturating_add(delta as i32)
        .clamp(i16::MIN as i32, i16::MAX as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combines_events_within_window() {
        let mut c = MouseCoalescer::new(2);
        let t0 = Instant::now();
        assert_eq!(c.push(3, -4, t0), None);
        assert_eq!(c.push(5, 10, t0 + Duration::from_millis(1)), None);
        assert!(c.has_pending());
        assert_eq!(
            c.flush_if_due(t0 + Duration::from_millis(2)),
            Some(MouseDelta { dx: 8, dy: 6 })
        );
        assert!(!c.has_pending());
        assert_eq!(c.flush(), None);
    }

    #[test]
    fn push_flushes_when_window_elapsed() {
        let mut c = MouseCoalescer::new(2);
        let t0 = Instant::now();
        assert_eq!(c.push(1, 2, t0), None);
        assert_eq!(
            c.push(4, 5, t0 + Duration::from_millis(2)),
            Some(MouseDelta { dx: 5, dy: 7 })
        );
        assert!(!c.has_pending());
    }

    #[test]
    fn saturates_instead_of_overflowing_i16() {
        let mut c = MouseCoalescer::new(10);
        let t0 = Instant::now();
        c.push(30000, -30000, t0);
        c.push(30000, -30000, t0);
        assert_eq!(
            c.flush(),
            Some(MouseDelta {
                dx: i16::MAX,
                dy: i16::MIN
            })
        );

        c.push(i16::MAX, i16::MAX, t0);
        c.push(i16::MAX, i16::MAX, t0);
        assert_eq!(
            c.flush(),
            Some(MouseDelta {
                dx: i16::MAX,
                dy: i16::MAX
            })
        );
    }

    #[test]
    fn immediate_flush_on_non_motion_event() {
        let mut c = MouseCoalescer::new(100);
        let t0 = Instant::now();
        c.push(7, 8, t0);
        // A key press or click flushes right away without waiting for window.
        assert_eq!(c.flush(), Some(MouseDelta { dx: 7, dy: 8 }));
        assert_eq!(c.flush(), None);
    }

    #[test]
    fn zero_window_flushes_every_event() {
        let mut c = MouseCoalescer::new(0);
        let t0 = Instant::now();
        assert_eq!(c.push(2, 3, t0), Some(MouseDelta { dx: 2, dy: 3 }));
        assert!(!c.has_pending());
    }

    #[test]
    fn flush_if_due_does_nothing_before_window() {
        let mut c = MouseCoalescer::new(2);
        let t0 = Instant::now();
        c.push(1, 1, t0);
        assert_eq!(c.flush_if_due(t0 + Duration::from_millis(1)), None);
        assert!(c.has_pending());
        assert_eq!(
            c.flush_if_due(t0 + Duration::from_millis(3)),
            Some(MouseDelta { dx: 1, dy: 1 })
        );
    }
}
