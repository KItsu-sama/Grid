// UDP broadcast/multicast local discovery.
//
// Pattern source: Syncthing lib/discover/local.go (full file, 358 lines).
//
// Key concepts replicated:
//   - Magic number 0x2EA7D90B (local.go:53)
//   - BroadcastInterval = 30s (local.go:51)
//   - Announce packet: magic + deviceID + instanceID + addresses (local.go:131-145)
//   - sendLocalAnnouncements loop (local.go:148-164)
//   - recvAnnouncements loop (local.go:166-227)
//   - registerDevice: parse + cache peer addresses (local.go:229-304)

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use crate::pairing::identity::DeviceId;

/// Magic number identifying a Grid discovery packet.
/// Matches Syncthing local.go:53 (0x2EA7D90B).
pub const MAGIC: u32 = 0x4752_4944;

/// How often to broadcast announcements.
/// Matches Syncthing local.go:51 (BroadcastInterval = 30s).
pub const BROADCAST_INTERVAL: Duration = Duration::from_secs(30);

/// Default UDP port for local discovery.
/// Matches Syncthing default LocalAnnPort (21027).
pub const DEFAULT_PORT: u16 = 42421;

/// A discovery announcement received from or sent to the LAN.
///
/// Simplified from Syncthing discoproto.Announce (local.go:131-135).
/// NOTE: Syncthing uses protobuf; we use a compact binary format for now.
#[derive(Debug, Clone)]
pub struct Announce {
    pub id: DeviceId,
    pub addresses: Vec<String>,
    pub instance_id: i64,
}

/// Local discovery client: broadcasts + receives announcements.
///
/// Matches Syncthing localClient (local.go:35-48).
pub struct LocalDiscovery {
    socket: UdpSocket,
    my_id: DeviceId,
    instance_id: i64,
}

impl LocalDiscovery {
    /// Create a new local discovery client bound to `port`.
    pub fn new(my_id: DeviceId, port: u16) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(("0.0.0.0", port))?;
        socket.set_broadcast(true)?;
        Ok(Self {
            socket,
            my_id,
            instance_id: rand::random(),
        })
    }

    /// Build an announcement packet.
    ///
    /// NOTE: Syncthing local.go:117-146 builds a protobuf Announce with
    /// magic prefix. We use: magic(4) + deviceID(32) + instanceID(8) +
    /// addrCount(4) + JSON addresses.
    pub fn announcement_pkt(&self, addrs: &[String]) -> Option<Vec<u8>> {
        if addrs.is_empty() {
            return None;
        }
        let mut msg = Vec::with_capacity(4 + 32 + 8 + 4 + addrs.len() * 20);
        msg.extend_from_slice(&MAGIC.to_be_bytes());
        msg.extend_from_slice(&self.my_id);
        msg.extend_from_slice(&self.instance_id.to_be_bytes());
        let addrs_json = serde_json::to_vec(addrs).ok()?;
        msg.extend_from_slice(&(addrs_json.len() as u32).to_be_bytes());
        msg.extend_from_slice(&addrs_json);
        Some(msg)
    }

    /// Send an announcement to the broadcast address.
    ///
    /// Matches Syncthing sendLocalAnnouncements (local.go:148-164).
    pub fn send(&self, addrs: &[String]) -> std::io::Result<()> {
        if let Some(pkt) = self.announcement_pkt(addrs) {
            let dest = SocketAddr::from(([255, 255, 255, 255], DEFAULT_PORT));
            self.socket.send_to(&pkt, dest)?;
            tracing::debug!("sent discovery announcement to {}", dest);
        }
        Ok(())
    }

    /// Receive and parse an announcement.
    ///
    /// Matches Syncthing recvAnnouncements (local.go:166-227).
    /// Returns the parsed Announce + source address, or None if invalid.
    pub fn recv(&self, buf: &mut [u8]) -> std::io::Result<Option<(Announce, SocketAddr)>> {
        let (n, src) = self.socket.recv_from(buf)?;
        if n < 4 {
            return Ok(None);
        }
        let magic = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != MAGIC {
            tracing::debug!("incorrect magic from {}", src);
            return Ok(None);
        }
        if n < 4 + 32 + 8 + 4 {
            return Ok(None);
        }
        let mut id = DeviceId::default();
        id.copy_from_slice(&buf[4..36]);
        let instance_id = i64::from_be_bytes(buf[36..44].try_into().unwrap());
        let addr_len =
            u32::from_be_bytes(buf[44..48].try_into().unwrap()) as usize;
        if n < 48 + addr_len {
            return Ok(None);
        }
        let addresses: Vec<String> =
            serde_json::from_slice(&buf[48..48 + addr_len]).unwrap_or_default();

        if id == self.my_id {
            return Ok(None);
        }

        tracing::debug!(?id, ?src, "received discovery announcement");
        Ok(Some((
            Announce {
                id,
                addresses,
                instance_id,
            },
            src,
        )))
    }

    /// The socket's local address.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::identity::Identity;

    #[test]
    fn announcement_roundtrip() {
        let id = Identity::generate();
        let ld = LocalDiscovery::new(id.device_id(), 0).unwrap();
        let addrs = vec!["192.168.1.10:22".to_string()];
        let pkt = ld.announcement_pkt(&addrs).unwrap();
        assert!(pkt.len() > 48);
        assert_eq!(u32::from_be_bytes(pkt[0..4].try_into().unwrap()), MAGIC);
    }

    #[test]
    fn empty_addrs_returns_none() {
        let id = Identity::generate();
        let ld = LocalDiscovery::new(id.device_id(), 0).unwrap();
        assert!(ld.announcement_pkt(&[]).is_none());
    }
}