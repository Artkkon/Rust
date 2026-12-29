//! Shared by the node and Desktop. The P2P port also selects the state
//! directory, so invalid input must never fall back to another instance.
pub const PORT_ERROR: &str = "P2P port must be between 1 and 64535";

pub fn ws_port(port: u16) -> Result<u16, &'static str> {
    port.checked_add(1000)
        .filter(|_| port != 0)
        .ok_or(PORT_ERROR)
}

// Only these fixed codes cross the process boundary. Detailed OS errors
// stay in the local node log.
pub const OFFERS_UNAVAILABLE: u8 = 41;
pub const TCP_UNAVAILABLE: u8 = 42;
pub const WS_UNAVAILABLE: u8 = 43;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_listener_ports_must_fit_without_wrapping() {
        assert_eq!(ws_port(1), Ok(1001));
        assert_eq!(ws_port(64535), Ok(65535));
        for port in [0, 64536, 65535] {
            assert!(ws_port(port).is_err());
        }
    }
}
