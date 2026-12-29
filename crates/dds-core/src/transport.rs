// Copyright 2026 Kurt Schwehr & Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! RTPS transport abstraction (`Transport`), deterministic fault-injecting
//! [`InProcessTransport`] for Miri/simulation testing, and [`UdpTransport`] over IPv4 sockets.

#![forbid(unsafe_code)]

use crate::rtps::Locator;
use dds_primitives::{DdsResult, ReturnCode};
use std::collections::{BTreeMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::{Arc, Mutex};

/// Maximum queued datagrams per endpoint mailbox in [`InProcessBus`].
pub const MAX_BUS_QUEUE_PER_ENDPOINT: usize = 1024;

/// Maximum UDP datagram payload size read into a single receive buffer.
pub const MAX_UDP_DATAGRAM_BYTES: usize = 65_507;

/// Deterministic link fault injection configuration for [`InProcessBus`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FaultConfig {
    /// Drop every Nth transmitted packet (`0` = disabled).
    pub drop_every_n: usize,
    /// Duplicate every Nth non-dropped transmitted packet (`0` = disabled).
    pub duplicate_every_n: usize,
    /// When `true`, new packets are inserted at the front of destination queues (LIFO reorder).
    pub reverse_reorder: bool,
    /// When `true`, all transmissions are silently dropped (network partition).
    pub partitioned: bool,
}

/// Abstract datagram transport used by RTPS participants.
pub trait Transport: Send {
    fn local_locator(&self) -> Locator;
    fn send_to(&mut self, dst: Locator, payload: &[u8]) -> DdsResult<()>;
    fn recv(&mut self) -> DdsResult<Option<(Locator, Vec<u8>)>>;
}

#[derive(Default)]
struct InProcessBusInner {
    queues: BTreeMap<Locator, VecDeque<(Locator, Vec<u8>)>>,
    tx_counter: usize,
    faults: FaultConfig,
}

/// Shared deterministic in-memory packet bus connecting [`InProcessTransport`] endpoints.
#[derive(Clone, Default)]
pub struct InProcessBus {
    inner: Arc<Mutex<InProcessBusInner>>,
}

impl InProcessBus {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_faults(&self, faults: FaultConfig) {
        if let Ok(mut g) = self.inner.lock() {
            g.faults = faults;
        }
    }

    #[must_use]
    pub fn create_transport(&self, local_locator: Locator) -> InProcessTransport {
        if let Ok(mut g) = self.inner.lock() {
            g.queues.entry(local_locator).or_default();
        }
        InProcessTransport {
            local: local_locator,
            bus: self.clone(),
        }
    }
}

/// Deterministic zero-syscall RTPS datagram transport backed by [`InProcessBus`].
#[derive(Clone)]
pub struct InProcessTransport {
    local: Locator,
    bus: InProcessBus,
}

impl Transport for InProcessTransport {
    fn local_locator(&self) -> Locator {
        self.local
    }

    fn send_to(&mut self, dst: Locator, payload: &[u8]) -> DdsResult<()> {
        let Ok(mut g) = self.bus.inner.lock() else {
            return Err(ReturnCode::Error);
        };
        g.tx_counter = g.tx_counter.saturating_add(1);
        let seq = g.tx_counter;
        let faults = g.faults;

        if faults.partitioned
            || (faults.drop_every_n > 0 && seq.is_multiple_of(faults.drop_every_n))
        {
            return Ok(());
        }

        let copies = if faults.duplicate_every_n > 0 && seq.is_multiple_of(faults.duplicate_every_n)
        {
            2
        } else {
            1
        };

        let Some(q) = g.queues.get_mut(&dst) else {
            return Ok(());
        };
        for _ in 0..copies {
            if q.len() >= MAX_BUS_QUEUE_PER_ENDPOINT {
                return Err(ReturnCode::OutOfResources);
            }
            if faults.reverse_reorder {
                q.push_front((self.local, payload.to_vec()));
            } else {
                q.push_back((self.local, payload.to_vec()));
            }
        }
        Ok(())
    }

    fn recv(&mut self) -> DdsResult<Option<(Locator, Vec<u8>)>> {
        let Ok(mut g) = self.bus.inner.lock() else {
            return Err(ReturnCode::Error);
        };
        Ok(g.queues.get_mut(&self.local).and_then(VecDeque::pop_front))
    }
}

/// Non-blocking UDPv4 socket transport mapping between [`SocketAddrV4`] and RTPS [`Locator`].
pub struct UdpTransport {
    socket: UdpSocket,
    local: Locator,
    recv_buf: Vec<u8>,
}

impl UdpTransport {
    /// Binds a non-blocking UDPv4 socket to `bind_ip` and `port` (`0` = ephemeral OS port).
    pub fn bind_ipv4(bind_ip: [u8; 4], port: u16) -> DdsResult<Self> {
        let addr = SocketAddrV4::new(Ipv4Addr::from(bind_ip), port);
        let socket = UdpSocket::bind(addr).map_err(|_| ReturnCode::Error)?;
        socket
            .set_nonblocking(true)
            .map_err(|_| ReturnCode::Error)?;
        let actual = socket.local_addr().map_err(|_| ReturnCode::Error)?;
        let std::net::SocketAddr::V4(v4) = actual else {
            return Err(ReturnCode::Error);
        };
        Ok(Self {
            socket,
            local: Locator::from_ipv4(v4.ip().octets(), u32::from(v4.port())),
            recv_buf: vec![0u8; MAX_UDP_DATAGRAM_BYTES],
        })
    }
}

impl Transport for UdpTransport {
    fn local_locator(&self) -> Locator {
        self.local
    }

    fn send_to(&mut self, dst: Locator, payload: &[u8]) -> DdsResult<()> {
        let Some(octets) = dst.ipv4_octets() else {
            return Err(ReturnCode::BadParameter);
        };
        let Ok(port) = u16::try_from(dst.port) else {
            return Err(ReturnCode::BadParameter);
        };
        let addr = SocketAddrV4::new(Ipv4Addr::from(octets), port);
        self.socket
            .send_to(payload, addr)
            .map(|_| ())
            .map_err(|_| ReturnCode::Error)
    }

    fn recv(&mut self) -> DdsResult<Option<(Locator, Vec<u8>)>> {
        match self.socket.recv_from(&mut self.recv_buf) {
            Ok((len, std::net::SocketAddr::V4(src))) => Ok(Some((
                Locator::from_ipv4(src.ip().octets(), u32::from(src.port())),
                self.recv_buf[..len].to_vec(),
            ))),
            Ok(_) => Err(ReturnCode::Unsupported),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(_) => Err(ReturnCode::Error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_process_bus_delivery_drop_duplicate_reorder_and_partition() {
        let bus = InProcessBus::new();
        let l1 = Locator::from_ipv4([127, 0, 0, 1], 7410);
        let l2 = Locator::from_ipv4([127, 0, 0, 1], 7411);
        let mut t1 = bus.create_transport(l1);
        let mut t2 = bus.create_transport(l2);

        t1.send_to(l2, b"hello").unwrap();
        assert_eq!(t2.recv().unwrap(), Some((l1, b"hello".to_vec())));
        assert_eq!(t2.recv().unwrap(), None);

        // Drop every 2nd packet & duplicate every packet
        bus.set_faults(FaultConfig {
            drop_every_n: 2,
            duplicate_every_n: 1,
            reverse_reorder: true,
            partitioned: false,
        });
        t1.send_to(l2, b"p2_dropped").unwrap(); // tx_counter=2 -> dropped
        t1.send_to(l2, b"p3_dup").unwrap(); // tx_counter=3 -> duplicated
        assert_eq!(t2.recv().unwrap().unwrap().1, b"p3_dup");
        assert_eq!(t2.recv().unwrap().unwrap().1, b"p3_dup");
        assert!(t2.recv().unwrap().is_none());

        // Partitioned drops all
        bus.set_faults(FaultConfig {
            partitioned: true,
            ..Default::default()
        });
        t1.send_to(l2, b"blocked").unwrap();
        assert!(t2.recv().unwrap().is_none());
    }

    #[cfg(not(miri))]
    #[test]
    fn udp_transport_loopback_roundtrip_and_invalid_locators() {
        let mut tx = UdpTransport::bind_ipv4([127, 0, 0, 1], 0).unwrap();
        let mut rx = UdpTransport::bind_ipv4([127, 0, 0, 1], 0).unwrap();
        assert_eq!(rx.recv().unwrap(), None);

        let bound_port = tx.local_locator().port as u16;
        assert_eq!(
            UdpTransport::bind_ipv4([127, 0, 0, 1], bound_port).err(),
            Some(ReturnCode::Error)
        );
        tx.send_to(rx.local_locator(), b"RTPS_PING").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let pkt = rx.recv().unwrap().unwrap();
        assert_eq!(pkt.0.port, tx.local_locator().port);
        assert_eq!(pkt.1, b"RTPS_PING");

        assert_eq!(
            tx.send_to(Locator::INVALID, b"x"),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            tx.send_to(Locator::from_ipv4([127, 0, 0, 1], 70000), b"x"),
            Err(ReturnCode::BadParameter)
        );
    }

    #[test]
    fn bus_unknown_destination_and_queue_limit() {
        let bus = InProcessBus::new();
        let l1 = Locator::from_ipv4([127, 0, 0, 1], 7410);
        let l2 = Locator::from_ipv4([127, 0, 0, 1], 7411);
        let unknown = Locator::from_ipv4([127, 0, 0, 1], 9999);
        let mut t1 = bus.create_transport(l1);
        let mut t2 = bus.create_transport(l2);
        // Unknown destination is silently dropped like unconnected UDP socket
        t1.send_to(unknown, b"ignored").unwrap();
        for _ in 0..MAX_BUS_QUEUE_PER_ENDPOINT {
            t1.send_to(l2, b"x").unwrap();
        }
        assert_eq!(t1.send_to(l2, b"overflow"), Err(ReturnCode::OutOfResources));
        assert!(t2.recv().unwrap().is_some());
    }
}
