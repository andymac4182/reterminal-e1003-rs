#![no_std]

pub mod pins {
    pub const BOOT: i32 = 0;
    pub const BATTERY_ADC: i32 = 1;
    pub const TOUCH_INTERRUPT: i32 = 2;
    pub const BUTTON_REFRESH: i32 = 3;
    pub const BUTTON_RIGHT: i32 = 4;
    pub const BUTTON_LEFT: i32 = 5;
    pub const EXPANSION_ADC: i32 = 6;
    pub const SPI_SCLK: i32 = 7;
    pub const SPI_MISO: i32 = 8;
    pub const SPI_MOSI: i32 = 9;
    pub const DISPLAY_CS: i32 = 10;
    pub const DISPLAY_DRIVE_ENABLE: i32 = 11;
    pub const DISPLAY_RESET: i32 = 12;
    pub const DISPLAY_READY: i32 = 13;
    pub const SD_CS: i32 = 14;
    pub const SD_DETECT: i32 = 15;
    pub const STATUS_LED: i32 = 16;
    pub const UART1_TX: i32 = 17;
    pub const UART1_RX: i32 = 18;
    pub const I2C_SDA: i32 = 19;
    pub const I2C_SCL: i32 = 20;
    pub const DISPLAY_CONTROLLER_ENABLE: i32 = 21;
    pub const MICROPHONE_ENABLE: i32 = 38;
    pub const SD_POWER_ENABLE: i32 = 39;
    pub const BATTERY_DIVIDER_ENABLE: i32 = 40;
    pub const MICROPHONE_DATA: i32 = 41;
    pub const MICROPHONE_CLOCK: i32 = 42;
    pub const UART0_TX: i32 = 43;
    pub const UART0_RX: i32 = 44;
    pub const BUZZER: i32 = 45;
    pub const HEADER_POWER_ENABLE: i32 = 46;
    pub const EXPANSION_GPIO: i32 = 47;
    pub const TOUCH_RESET: i32 = 48;
}

// The Seeed reference driver probes the GT911's default address first, then
// the alternate address selected by the INT level during reset.
pub const TOUCH_ADDRESS_PRIMARY: u8 = 0x5d;
pub const TOUCH_ADDRESS_FALLBACK: u8 = 0x14;
pub const DISPLAY_WIDTH: u16 = 1872;
pub const DISPLAY_HEIGHT: u16 = 1404;
pub const GT911_MAX_CONTACTS: u8 = 5;
/// Consecutive status=0/INT-high polls required before inferring a missed
/// release. A GT911 may briefly expose no ready sample between reports while a
/// finger remains down, so one idle poll is not sufficient evidence.
pub const GT911_IDLE_RELEASE_POLLS: u8 = 3;
/// Consecutive status=0/INT-high samples required after a display refresh
/// before a new contact may become a `Down` event.
pub const GT911_REARM_IDLE_POLLS: u8 = 5;

pub const fn gt911_register_bytes(register: u16) -> [u8; 2] {
    register.to_be_bytes()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gt911RawPoint {
    pub track_id: u8,
    pub x: u16,
    pub y: u16,
    pub area: u16,
}

pub const fn gt911_product_id_valid(product_id: [u8; 4]) -> bool {
    product_id[0] == b'9' && product_id[1] == b'1' && product_id[2] == b'1'
}

pub const fn decode_gt911_point(payload: [u8; 8]) -> Gt911RawPoint {
    Gt911RawPoint {
        track_id: payload[0],
        x: u16::from_le_bytes([payload[1], payload[2]]),
        y: u16::from_le_bytes([payload[3], payload[4]]),
        area: u16::from_le_bytes([payload[5], payload[6]]),
    }
}

pub const fn gt911_point_payload_is_empty(payload: [u8; 8]) -> bool {
    payload[1] == 0
        && payload[2] == 0
        && payload[3] == 0
        && payload[4] == 0
        && payload[5] == 0
        && payload[6] == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gt911StatusAction {
    Idle,
    Release,
    Read {
        reported_contacts: u8,
        used_fallback: bool,
    },
    InvalidCount(u8),
}

/// Decide what to do with a GT911 status byte.
///
/// Normally bit 7 announces a complete sample. Some E1003 controller revisions
/// have been observed to assert INT or publish the contact count before bit 7
/// becomes visible, so those signals are accepted as bounded fallbacks.
pub const fn gt911_status_action(status: u8, interrupt_low: bool) -> Gt911StatusAction {
    let ready = status & 0x80 != 0;
    let contacts = status & 0x0f;
    if contacts > GT911_MAX_CONTACTS {
        return Gt911StatusAction::InvalidCount(contacts);
    }
    if contacts > 0 {
        return Gt911StatusAction::Read {
            reported_contacts: contacts,
            used_fallback: !ready,
        };
    }
    if ready {
        return Gt911StatusAction::Release;
    }
    if interrupt_low {
        return Gt911StatusAction::Read {
            reported_contacts: 0,
            used_fallback: true,
        };
    }
    Gt911StatusAction::Idle
}

/// Scale the configured GT911 coordinate range into the logical E1003 display.
pub const fn scale_touch_to_display(
    raw_x: u16,
    raw_y: u16,
    raw_max_x: u16,
    raw_max_y: u16,
) -> Option<(u16, u16)> {
    if raw_max_x == 0 || raw_max_y == 0 {
        return None;
    }
    let scaled_x = raw_x as u32 * DISPLAY_WIDTH as u32 / raw_max_x as u32;
    let scaled_y = raw_y as u32 * DISPLAY_HEIGHT as u32 / raw_max_y as u32;
    let x = if scaled_x >= DISPLAY_WIDTH as u32 {
        DISPLAY_WIDTH - 1
    } else {
        scaled_x as u16
    };
    let y = if scaled_y >= DISPLAY_HEIGHT as u32 {
        DISPLAY_HEIGHT - 1
    } else {
        scaled_y as u16
    };
    Some((x, y))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchTransition {
    Down,
    Move,
    Up,
}

/// Controller observation used to guard a new screen generation from touches
/// that began while the slow e-paper refresh was still in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchGateObservation {
    Contact,
    Release,
    Idle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchGateDecision {
    Pass,
    Suppress,
    Rearmed,
}

/// Requires a continuous contact-free interval before accepting another tap.
///
/// An explicit release starts the quiet interval but cannot arm the gate by
/// itself. This prevents a train of taps made during an e-paper refresh from
/// falling through onto controls in the newly rendered screen.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TouchInputGate {
    armed: bool,
    quiet_polls: u8,
}

impl TouchInputGate {
    pub const fn is_armed(&self) -> bool {
        self.armed
    }

    pub const fn quiet_polls(&self) -> u8 {
        self.quiet_polls
    }

    pub fn disarm(&mut self) {
        self.armed = false;
        self.quiet_polls = 0;
    }

    pub fn observe(&mut self, observation: TouchGateObservation) -> TouchGateDecision {
        if self.armed {
            return TouchGateDecision::Pass;
        }

        match observation {
            TouchGateObservation::Contact | TouchGateObservation::Release => {
                self.quiet_polls = 0;
                TouchGateDecision::Suppress
            }
            TouchGateObservation::Idle => {
                self.quiet_polls = self.quiet_polls.saturating_add(1);
                if self.quiet_polls < GT911_REARM_IDLE_POLLS {
                    TouchGateDecision::Suppress
                } else {
                    self.armed = true;
                    self.quiet_polls = 0;
                    TouchGateDecision::Rearmed
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchContact {
    pub track_id: u8,
    pub x: u16,
    pub y: u16,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TouchEdgeTracker {
    current: Option<TouchContact>,
    idle_observations: u8,
}

impl TouchEdgeTracker {
    pub const fn current(&self) -> Option<TouchContact> {
        self.current
    }

    pub fn reset(&mut self) {
        self.current = None;
        self.idle_observations = 0;
    }

    pub fn update(&mut self, contact: Option<TouchContact>) -> Option<TouchTransition> {
        let transition = match (self.current, contact) {
            (None, None) => None,
            (None, Some(_)) => Some(TouchTransition::Down),
            (Some(_), None) => Some(TouchTransition::Up),
            (Some(previous), Some(current)) if previous != current => Some(TouchTransition::Move),
            (Some(_), Some(_)) => None,
        };
        self.current = contact;
        self.idle_observations = 0;
        transition
    }

    /// Observe a poll where status is zero and the active-low INT line is high.
    ///
    /// GT911 normally publishes a ready+zero release sample, but that sample can
    /// be lost when polling is suspended for an e-paper refresh. Requiring a
    /// short run of idle polls recovers the edge state without treating a single
    /// inter-report gap as a release.
    pub fn observe_idle(&mut self) -> Option<TouchTransition> {
        if self.current.is_none() {
            self.idle_observations = 0;
            return None;
        }

        self.idle_observations = self.idle_observations.saturating_add(1);
        if self.idle_observations < GT911_IDLE_RELEASE_POLLS {
            return None;
        }

        self.current = None;
        self.idle_observations = 0;
        Some(TouchTransition::Up)
    }
}

/// Map GT911 coordinates into the E1003's logical display coordinate space.
///
/// Seeed's E1003 touch reference maps both axes directly. The panel's physical
/// X mirroring is handled separately by the IT8951 framebuffer transport and
/// must not be applied to touch input a second time.
pub const fn touch_to_display(raw_x: u16, raw_y: u16) -> (u16, u16) {
    match scale_touch_to_display(raw_x, raw_y, DISPLAY_WIDTH, DISPLAY_HEIGHT) {
        Some(point) => point,
        None => (0, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn touch_axes_map_directly_and_clamp_to_the_display() {
        assert_eq!(touch_to_display(0, 0), (0, 0));
        assert_eq!(touch_to_display(1871, 1403), (1871, 1403));
        assert_eq!(touch_to_display(u16::MAX, u16::MAX), (1871, 1403));
    }

    #[test]
    fn gt911_probe_order_matches_the_seeed_reference_driver() {
        assert_eq!(TOUCH_ADDRESS_PRIMARY, 0x5d);
        assert_eq!(TOUCH_ADDRESS_FALLBACK, 0x14);
    }

    #[test]
    fn status_decoder_uses_ready_count_and_interrupt_fallbacks() {
        assert_eq!(gt911_status_action(0, false), Gt911StatusAction::Idle);
        assert_eq!(gt911_status_action(0x80, false), Gt911StatusAction::Release);
        assert_eq!(
            gt911_status_action(0x81, false),
            Gt911StatusAction::Read {
                reported_contacts: 1,
                used_fallback: false,
            }
        );
        assert_eq!(
            gt911_status_action(0x01, false),
            Gt911StatusAction::Read {
                reported_contacts: 1,
                used_fallback: true,
            }
        );
        assert_eq!(
            gt911_status_action(0, true),
            Gt911StatusAction::Read {
                reported_contacts: 0,
                used_fallback: true,
            }
        );
        assert_eq!(
            gt911_status_action(0x86, false),
            Gt911StatusAction::InvalidCount(6)
        );
    }

    #[test]
    fn product_and_point_payloads_are_decoded_explicitly() {
        assert_eq!(gt911_register_bytes(0x814e), [0x81, 0x4e]);
        assert!(gt911_product_id_valid(*b"911\0"));
        assert!(gt911_product_id_valid(*b"911A"));
        assert!(!gt911_product_id_valid(*b"9271"));

        let payload = [3, 0x34, 0x12, 0x78, 0x56, 0xbc, 0x9a, 0];
        assert_eq!(
            decode_gt911_point(payload),
            Gt911RawPoint {
                track_id: 3,
                x: 0x1234,
                y: 0x5678,
                area: 0x9abc,
            }
        );
        assert!(!gt911_point_payload_is_empty(payload));
        assert!(gt911_point_payload_is_empty([0; 8]));
    }

    #[test]
    fn configured_touch_range_is_scaled_and_clamped() {
        assert_eq!(scale_touch_to_display(0, 0, 1872, 1404), Some((0, 0)));
        assert_eq!(
            scale_touch_to_display(936, 702, 1872, 1404),
            Some((936, 702))
        );
        assert_eq!(
            scale_touch_to_display(2048, 1024, 4096, 2048),
            Some((936, 702))
        );
        assert_eq!(
            scale_touch_to_display(u16::MAX, u16::MAX, 1872, 1404),
            Some((1871, 1403))
        );
        assert_eq!(scale_touch_to_display(1, 1, 0, 1404), None);
    }

    #[test]
    fn edge_tracker_suppresses_held_samples_and_reports_release() {
        let mut tracker = TouchEdgeTracker::default();
        let first = TouchContact {
            track_id: 0,
            x: 400,
            y: 700,
        };
        let moved = TouchContact { x: 420, ..first };
        assert_eq!(tracker.update(Some(first)), Some(TouchTransition::Down));
        assert_eq!(tracker.update(Some(first)), None);
        assert_eq!(tracker.update(Some(moved)), Some(TouchTransition::Move));
        assert_eq!(tracker.update(None), Some(TouchTransition::Up));
        assert_eq!(tracker.update(None), None);
    }

    #[test]
    fn edge_tracker_requires_consecutive_idle_polls_to_infer_release() {
        let mut tracker = TouchEdgeTracker::default();
        let contact = TouchContact {
            track_id: 0,
            x: 400,
            y: 700,
        };
        assert_eq!(tracker.update(Some(contact)), Some(TouchTransition::Down));
        assert_eq!(tracker.observe_idle(), None);
        assert_eq!(tracker.observe_idle(), None);

        // A new contact report proves the preceding idle gap was transient.
        assert_eq!(tracker.update(Some(contact)), None);
        assert_eq!(tracker.observe_idle(), None);
        assert_eq!(tracker.observe_idle(), None);
        assert_eq!(tracker.current(), Some(contact));
        assert_eq!(tracker.observe_idle(), Some(TouchTransition::Up));
        assert_eq!(tracker.current(), None);
        assert_eq!(tracker.update(Some(contact)), Some(TouchTransition::Down));
    }

    #[test]
    fn refresh_gate_suppresses_contacts_until_five_clean_idle_polls() {
        let mut gate = TouchInputGate::default();
        assert!(!gate.is_armed());

        for expected in 1..GT911_REARM_IDLE_POLLS {
            assert_eq!(
                gate.observe(TouchGateObservation::Idle),
                TouchGateDecision::Suppress
            );
            assert_eq!(gate.quiet_polls(), expected);
        }
        assert_eq!(
            gate.observe(TouchGateObservation::Idle),
            TouchGateDecision::Rearmed
        );
        assert!(gate.is_armed());
        assert_eq!(gate.quiet_polls(), 0);
        assert_eq!(
            gate.observe(TouchGateObservation::Contact),
            TouchGateDecision::Pass
        );
    }

    #[test]
    fn refresh_gate_restarts_quiet_interval_for_tap_train() {
        let mut gate = TouchInputGate::default();
        let mut edges = TouchEdgeTracker::default();
        let contact = TouchContact {
            track_id: 0,
            x: 1526,
            y: 1068,
        };
        for _ in 0..GT911_REARM_IDLE_POLLS - 1 {
            assert_eq!(
                gate.observe(TouchGateObservation::Idle),
                TouchGateDecision::Suppress
            );
        }

        // A contact that appeared during refresh is consumed and invalidates
        // the almost-complete quiet interval. Its release is consumed too.
        assert_eq!(
            gate.observe(TouchGateObservation::Contact),
            TouchGateDecision::Suppress
        );
        assert_eq!(gate.quiet_polls(), 0);
        // The gated contact never enters edge tracking, so it cannot fall
        // through as either Down or Move on the newly rendered UI.
        assert_eq!(edges.current(), None);
        assert_eq!(
            gate.observe(TouchGateObservation::Release),
            TouchGateDecision::Suppress
        );
        assert!(!gate.is_armed());

        for _ in 0..GT911_REARM_IDLE_POLLS - 1 {
            assert_eq!(
                gate.observe(TouchGateObservation::Idle),
                TouchGateDecision::Suppress
            );
        }
        assert_eq!(
            gate.observe(TouchGateObservation::Contact),
            TouchGateDecision::Suppress
        );
        assert_eq!(gate.quiet_polls(), 0);

        for _ in 0..GT911_REARM_IDLE_POLLS - 1 {
            assert_eq!(
                gate.observe(TouchGateObservation::Idle),
                TouchGateDecision::Suppress
            );
        }
        assert_eq!(
            gate.observe(TouchGateObservation::Idle),
            TouchGateDecision::Rearmed
        );
        assert_eq!(
            gate.observe(TouchGateObservation::Contact),
            TouchGateDecision::Pass
        );
        assert_eq!(edges.update(Some(contact)), Some(TouchTransition::Down));

        gate.disarm();
        assert!(!gate.is_armed());
        assert_eq!(gate.quiet_polls(), 0);
    }
}
