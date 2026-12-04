//! Time-based presentation state for a single auxiliary inspector viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Hidden,
    Opening,
    Open,
    Closing,
}

#[derive(Debug)]
pub struct Motion {
    pub phase: Phase,
    progress: f32,
}
impl Default for Motion {
    fn default() -> Self {
        Self {
            phase: Phase::Hidden,
            progress: 0.0,
        }
    }
}
impl Motion {
    pub fn progress(&self) -> f32 {
        self.progress
    }
    pub fn advance(&mut self, open: bool, seconds: f32) {
        let dt = if seconds.is_finite() {
            seconds.max(0.0)
        } else {
            0.0
        };
        if open {
            self.progress = (self.progress + dt / 0.210).min(1.0);
            self.phase = if self.progress >= 1.0 {
                Phase::Open
            } else {
                Phase::Opening
            };
        } else {
            self.progress = (self.progress - dt / 0.150).max(0.0);
            self.phase = if self.progress <= 0.0 {
                Phase::Hidden
            } else {
                Phase::Closing
            };
        }
    }
    pub fn animating(&self) -> bool {
        matches!(self.phase, Phase::Opening | Phase::Closing)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn open_and_close_have_distinct_durations() {
        let mut m = Motion::default();
        m.advance(true, 0.105);
        assert!((m.progress() - 0.5).abs() < 1e-5);
        m.advance(true, 0.105);
        assert_eq!(m.phase, Phase::Open);
        m.advance(false, 0.075);
        assert!((m.progress() - 0.5).abs() < 1e-5);
        m.advance(false, 0.075);
        assert_eq!(m.phase, Phase::Hidden);
    }
    #[test]
    fn reversing_preserves_current_progress_and_invalid_time_does_not_jump() {
        let mut m = Motion::default();
        m.advance(true, 0.105);
        let x = m.progress();
        m.advance(false, 0.0);
        assert_eq!(m.progress(), x);
        m.advance(false, 0.03);
        assert!(m.progress() < x);
        let x = m.progress();
        m.advance(true, f32::NAN);
        assert_eq!(m.progress(), x);
        m.advance(true, 0.01);
        assert!(m.progress() > x);
    }
}
