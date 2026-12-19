//! Buffer sizes for the netstack. One fixed, middle-of-the-road profile: a phone-sized tunnel does not need a
//! per-device table, and a fixed profile makes behaviour the same on every device.

#[derive(Debug, Clone, Copy)]
pub enum Tier {
    Medium,
}

#[derive(Debug, Clone, Copy)]
pub struct Tuning {
    pub tier: Tier,
}

pub fn tuning() -> &'static Tuning {
    static T: Tuning = Tuning { tier: Tier::Medium };
    &T
}

pub fn netstack_tcp_rx_buf_bytes() -> usize {
    256 * 1024
}

pub fn netstack_tcp_tx_buf_bytes() -> usize {
    256 * 1024
}

pub fn netstack_udp_buf_bytes() -> usize {
    64 * 1024
}

pub fn channel_capacity() -> usize {
    512
}
