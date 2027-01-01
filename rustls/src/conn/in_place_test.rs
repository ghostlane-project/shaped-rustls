//! Application data that is encrypted where the caller has it.
//!
//! What is behind each write is checked by the peer: it opens the records with
//! the sequence numbers it counts itself.

#[macro_rules_attribute::apply(test_for_each_provider)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::ops::DerefMut;
    use std::io::{self, IoSlice, Read, Write};

    use pki_types::pem::PemObject;
    use pki_types::{CertificateDer, PrivateKeyDer, ServerName};

    use crate::client::{ClientConfig, ClientConnection};
    use crate::conn::{ConnectionCommon, SideData};
    use crate::crypto::CryptoProvider;
    use crate::server::{ServerConfig, ServerConnection};
    use crate::suites::SupportedCipherSuite;
    use crate::sync::Arc;
    use crate::{RootCertStore, SupportedProtocolVersion, version};

    /// Plaintext bytes in the largest record.
    const FULL: usize = 16_384;
    /// What a record of TLS 1.3 has beside its data.
    const MORE: usize = 5 + 1 + 16;

    #[test]
    fn the_peer_reads_what_was_encrypted_in_place() {
        for suite in suites() {
            let (mut client, mut server) = handshake(&version::TLS13, Some(suite));
            for len in [1, 15, FULL - 1, FULL, FULL + 1, 130_144, 16 * FULL] {
                let data = pattern(len);
                let mut buffer = data.clone();
                buffer.extend([0xa5; 3]);
                let mut wire = Wire::default();
                let taken = client.write_in_place(&mut buffer, len, &mut wire);
                assert_eq!(taken.unwrap(), len, "{suite:?}");
                assert_eq!(
                    buffer[len..],
                    [0xa5; 3],
                    "{suite:?}: what is behind the data"
                );
                assert!(!client.wants_write());

                // One write, and the records that `writer()` makes.
                assert_eq!(wire.writes, 1);
                assert_eq!(records(&wire.bytes), records_of(len), "{suite:?}");
                assert!(receive(&mut server, &wire.bytes) == data, "{suite:?} {len}");

                // The next is one of the writer's, with the number after them.
                client
                    .writer()
                    .write_all(b"more")
                    .unwrap();
                assert_eq!(receive(&mut server, &send(&mut client)), b"more");
            }
        }
    }

    #[test]
    fn what_the_carrier_does_not_take_is_kept() {
        let (mut client, mut server) = handshake(&version::TLS13, None);
        let len = 3 * FULL + 100;
        let all = len + 4 * MORE;
        let edges = [0, FULL + MORE, 2 * (FULL + MORE), 3 * (FULL + MORE), all];
        let mut takes = vec![1, 5, 6, 77_777 % all, all - 1];
        for edge in edges {
            takes.extend([
                edge.saturating_sub(17),
                edge.saturating_sub(1),
                edge,
                edge + 3,
            ]);
        }
        for take in takes {
            let data = pattern(len);
            let mut buffer = data.clone();
            buffer.push(0);
            let mut wire = Wire {
                room: Some(take),
                ..Wire::default()
            };
            let taken = client.write_in_place(&mut buffer, len, &mut wire);
            assert_eq!(taken.unwrap(), len);
            assert_eq!(wire.bytes.len(), Ord::min(take, all));
            assert_eq!(client.wants_write(), take < all, "{take}");
            if take < all {
                // Nothing goes between them.
                let mut next = [1; 9];
                assert_eq!(
                    client
                        .write_in_place(&mut next, 8, &mut Wire::default())
                        .unwrap(),
                    0
                );
                assert_eq!(next, [1; 9]);
            }
            let mut bytes = wire.bytes;
            bytes.extend(send(&mut client));
            assert_eq!(records(&bytes), records_of(len));
            assert!(receive(&mut server, &bytes) == data, "{take}");
        }
    }

    #[test]
    fn a_carrier_that_fails_leaves_the_records_to_the_next_write() {
        let (mut client, mut server) = handshake(&version::TLS13, None);
        let data = pattern(FULL + 10);
        let mut buffer = data.clone();
        buffer.push(0);
        let error = client
            .write_in_place(&mut buffer, data.len(), &mut Broken)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(receive(&mut server, &send(&mut client)) == data);
    }

    #[test]
    fn the_buffer_may_end_with_the_data() {
        for suite in suites() {
            let (mut client, mut server) = handshake(&version::TLS13, Some(suite));
            for len in [0, 1, FULL - 1, FULL, FULL + 1, 3 * FULL, 16 * FULL] {
                for room in [None, Some(0), Some(7), Some(len / 2 + 9), Some(len + 21)] {
                    let data = pattern(len);
                    let mut buffer = data.clone();
                    let mut wire = Wire {
                        room,
                        ..Wire::default()
                    };
                    let taken = client.write_in_place(&mut buffer, len, &mut wire);
                    assert_eq!(taken.unwrap(), len);
                    // One write as well.
                    assert_eq!(wire.writes, usize::from(len > 0));
                    wire.bytes.extend(send(&mut client));
                    assert_eq!(records(&wire.bytes), records_of(len));
                    assert!(
                        receive(&mut server, &wire.bytes) == data,
                        "{suite:?} {len} {room:?}"
                    );
                }
            }
        }
        // No more than its room, whatever is asked, and 16 records.
        let (mut client, mut server) = handshake(&version::TLS13, None);
        for len in [100, 20 * FULL] {
            let mut buffer = pattern(len);
            let mut wire = Wire::default();
            let taken = client.write_in_place(&mut buffer, usize::MAX, &mut wire);
            let most = Ord::min(len, 16 * FULL);
            assert_eq!(taken.unwrap(), most);
            assert!(receive(&mut server, &wire.bytes) == pattern(len)[..most]);
            assert!(buffer[most..] == pattern(len)[most..]);
        }
    }

    #[test]
    fn what_is_kept_takes_no_more_room_than_it_needs() {
        let (mut client, mut server) = handshake(&version::TLS13, None);
        for len in [1, 1000, FULL, 2 * FULL + 1] {
            let all: usize = records_of(len).iter().sum();
            for room in [0, 1, 5, len, all - 17, all - 1] {
                let mut buffer = pattern(len + 1);
                let mut wire = Wire {
                    room: Some(room),
                    ..Wire::default()
                };
                client
                    .write_in_place(&mut buffer, len, &mut wire)
                    .unwrap();
                let kept = &client.core.common_state.sendable_tls;
                assert_eq!(kept.len(), all - room);
                assert_eq!(kept.capacity(), all - room, "{len} {room}");
                wire.bytes.extend(send(&mut client));
                assert!(receive(&mut server, &wire.bytes) == pattern(len));
            }
        }
    }

    #[test]
    fn a_connection_that_has_failed_sends_no_more() {
        let (mut client, mut server) = handshake(&version::TLS13, None);
        server
            .writer()
            .write_all(b"hello")
            .unwrap();
        let mut bytes = send(&mut server);
        *bytes.last_mut().unwrap() ^= 1;
        client
            .read_tls(&mut &bytes[..])
            .unwrap();
        client
            .process_new_packets()
            .unwrap_err();
        // It says so to the other side.
        assert!(!send(&mut client).is_empty());
        let mut buffer = pattern(101);
        let mut wire = Wire::default();
        let taken = client.write_in_place(&mut buffer, 100, &mut wire);
        assert_eq!(taken.unwrap(), 0);
        assert!(buffer == pattern(101));
        assert!(wire.bytes.is_empty());
        assert!(client.writer().write(&buffer).is_err());
    }

    #[test]
    fn it_is_left_to_the_writer_where_it_cannot_be_done() {
        let refused = |connection: &mut ClientConnection| {
            let mut buffer = pattern(101);
            let mut wire = Wire::default();
            let taken = connection.write_in_place(&mut buffer, 100, &mut wire);
            assert_eq!(taken.unwrap(), 0);
            assert!(buffer == pattern(101));
            assert!(wire.bytes.is_empty());
        };

        // Before the handshake is over.
        let (client, _) = configs(&version::TLS13, None);
        let mut client = ClientConnection::new(client, name()).unwrap();
        refused(&mut client);

        // While the connection has something to write, and after its last word.
        let (mut client, mut server) = handshake(&version::TLS13, None);
        client
            .writer()
            .write_all(b"first")
            .unwrap();
        refused(&mut client);
        assert_eq!(receive(&mut server, &send(&mut client)), b"first");
        client.send_close_notify();
        send(&mut client);
        refused(&mut client);

        #[cfg(feature = "tls12")]
        refused(&mut handshake(&version::TLS12, None).0);
    }

    #[test]
    fn the_key_is_replaced_by_the_writer() {
        // Of the ones that have a limit.
        for suite in suites() {
            if records_a_key(suite) == u64::MAX {
                continue;
            }
            for left in 0..8 {
                let (mut client, mut server) = handshake(&version::TLS13, Some(suite));
                // aws-lc goes by the first nonce of a key, which is that of its record 0.
                client.writer().write_all(b"0").unwrap();
                assert_eq!(receive(&mut server, &send(&mut client)), b"0");
                set_records_left(&mut client, left, &mut server);
                let data = pattern(3 * FULL);
                let mut in_place = Vec::new();
                for _ in 0..4 {
                    let mut buffer = data.clone();
                    buffer.push(0);
                    let mut wire = Wire::default();
                    let taken = client
                        .write_in_place(&mut buffer, data.len(), &mut wire)
                        .unwrap();
                    in_place.push(taken > 0);
                    if taken == 0 {
                        assert!(buffer[..data.len()] == data);
                        client
                            .writer()
                            .write_all(&data)
                            .unwrap();
                        wire.bytes = send(&mut client);
                    }
                    assert!(
                        receive(&mut server, &wire.bytes) == data,
                        "{suite:?} {left}"
                    );
                }
                // As long as the key has more than the records of a write, once by the writer,
                // which says that there is a new one, and with that.
                let before = (left.saturating_sub(1) / 3) as usize;
                let mut expected = vec![true; 4];
                expected[before] = false;
                assert_eq!(in_place, expected, "{suite:?} {left}");
            }
        }
    }

    /// How many records a key of `suite` may encrypt.
    fn records_a_key(suite: SupportedCipherSuite) -> u64 {
        suite
            .tls13()
            .unwrap()
            .common
            .confidentiality_limit
    }

    /// Has both sides count as if only `left` more records of the client may be encrypted.
    fn set_records_left(client: &mut ClientConnection, left: u64, server: &mut ServerConnection) {
        let next = client
            .core
            .common_state
            .record_layer
            .skip_to_last(left);
        server
            .core
            .common_state
            .record_layer
            .expect_record(next);
    }

    /// A carrier that takes as many bytes as it has room for.
    #[derive(Default)]
    struct Wire {
        bytes: Vec<u8>,
        writes: usize,
        room: Option<usize>,
    }

    impl Write for Wire {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.write_vectored(&[IoSlice::new(bytes)])
        }

        fn write_vectored(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
            self.writes += 1;
            let before = self.bytes.len();
            for part in parts {
                self.bytes.extend_from_slice(part);
            }
            if let Some(room) = self.room {
                if room == 0 {
                    self.bytes.truncate(before);
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                self.bytes.truncate(before + room);
            }
            Ok(self.bytes.len() - before)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A carrier that is gone.
    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The length of each record in `wire`, with its header.
    fn records(mut wire: &[u8]) -> Vec<usize> {
        let mut records = Vec::new();
        while !wire.is_empty() {
            assert_eq!(wire[..3], [0x17, 3, 3]);
            let len = 5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]));
            records.push(len);
            wire = &wire[len..];
        }
        records
    }

    /// Those of `len` bytes of data.
    fn records_of(len: usize) -> Vec<usize> {
        pattern(len)
            .chunks(FULL)
            .map(|data| data.len() + MORE)
            .collect()
    }

    fn suites() -> Vec<SupportedCipherSuite> {
        super::provider::default_provider()
            .cipher_suites
            .into_iter()
            .filter(|suite| suite.tls13().is_some())
            .collect()
    }

    fn name() -> ServerName<'static> {
        ServerName::try_from("localhost").unwrap()
    }

    fn configs(
        version: &'static SupportedProtocolVersion,
        suite: Option<SupportedCipherSuite>,
    ) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        let mut provider: CryptoProvider = super::provider::default_provider();
        if let Some(suite) = suite {
            provider.cipher_suites = vec![suite];
        }
        let provider = Arc::new(provider);
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                &include_bytes!("../../../test-ca/rsa-2048/ca.der")[..],
            ))
            .unwrap();
        let client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from(&include_bytes!("../../../test-ca/rsa-2048/end.der")[..]),
                    CertificateDer::from(
                        &include_bytes!("../../../test-ca/rsa-2048/inter.der")[..],
                    ),
                ],
                PrivateKeyDer::from_pem_reader(
                    &mut include_bytes!("../../../test-ca/rsa-2048/end.key").as_slice(),
                )
                .unwrap(),
            )
            .unwrap();
        (Arc::new(client), Arc::new(server))
    }

    fn handshake(
        version: &'static SupportedProtocolVersion,
        suite: Option<SupportedCipherSuite>,
    ) -> (ClientConnection, ServerConnection) {
        let (client, server) = configs(version, suite);
        let mut client = ClientConnection::new(client, name()).unwrap();
        let mut server = ServerConnection::new(server).unwrap();
        while client.is_handshaking() || server.is_handshaking() {
            receive(&mut server, &send(&mut client));
            receive(&mut client, &send(&mut server));
        }
        // TLS 1.3 session tickets.
        receive(&mut client, &send(&mut server));
        (client, server)
    }

    /// Everything `from` has to send.
    fn send(from: &mut impl DerefMut<Target = ConnectionCommon<impl SideData>>) -> Vec<u8> {
        let mut wire = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut wire).unwrap();
        }
        wire
    }

    /// The plaintext of `bytes`, received by `to`.
    fn receive(
        to: &mut impl DerefMut<Target = ConnectionCommon<impl SideData>>,
        mut bytes: &[u8],
    ) -> Vec<u8> {
        let mut received = Vec::new();
        let mut chunk = [0; 4096];
        while !bytes.is_empty() {
            assert!(to.read_tls(&mut bytes).unwrap() > 0);
            to.process_new_packets().unwrap();
            loop {
                match to.reader().read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => received.extend_from_slice(&chunk[..n]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("{error}"),
                }
            }
        }
        received
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i % 253) as u8)
            .collect()
    }
}
