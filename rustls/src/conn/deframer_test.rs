//! The deframer buffer of a connection between records.
//!
//! A connection keeps the bytes it read from the socket in a deframer buffer
//! until they form whole records. A full record takes up to `MAX_WIRE_SIZE`
//! (18,437) bytes, which iOS rounds up to 32 KiB, and a phone holds hundreds of
//! idle connections. So once every buffered byte is processed the buffer is
//! released, and it grows again when the next record arrives.
//!
//! A caller that reads in bulk lends the connection a larger buffer for it, and
//! takes what the records hold where it wants it: the second half of the tests.

#[macro_rules_attribute::apply(test_for_each_provider)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::ops::DerefMut;
    use std::io::{self, Read, Write};

    use pki_types::pem::PemObject;
    use pki_types::{CertificateDer, PrivateKeyDer, ServerName};

    use crate::client::{ClientConfig, ClientConnection};
    use crate::conn::{ConnectionCommon, PlaintextSink, SideData};
    use crate::msgs::deframer::buffers::READ_SIZE;
    use crate::msgs::message::MAX_WIRE_SIZE;
    use crate::server::{ServerConfig, ServerConnection};
    use crate::sync::Arc;
    use crate::{Error, RootCertStore, SupportedProtocolVersion, version};

    /// Plaintext bytes in the largest record a peer sends.
    const FULL_RECORD: usize = 16_384;

    #[test]
    fn idle_connection_holds_no_deframer_buffer() {
        for version in versions() {
            let (mut client, mut server) = handshake(version);
            assert_eq!(client.deframer_buffer.capacity(), 0, "{version:?}");
            assert_eq!(server.deframer_buffer.capacity(), 0, "{version:?}");

            // Application data both ways, records split across reads.
            let down = pattern(3 * FULL_RECORD + 100);
            server
                .writer()
                .write_all(&down)
                .unwrap();
            assert_eq!(
                deliver(&mut server, &mut client, &[5_000]),
                down,
                "{version:?}"
            );
            let up = pattern(FULL_RECORD + 7);
            client.writer().write_all(&up).unwrap();
            assert_eq!(
                deliver(&mut client, &mut server, &[3_000]),
                up,
                "{version:?}"
            );

            assert_eq!(client.deframer_buffer.capacity(), 0, "{version:?}");
            assert_eq!(server.deframer_buffer.capacity(), 0, "{version:?}");

            // A read that finds nothing, as tokio-rustls's pending read does,
            // is offered no more than the small buffer.
            let err = client
                .read_tls(&mut WouldBlock)
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
            assert!(
                client.deframer_buffer.capacity() <= READ_SIZE,
                "{version:?}: {} bytes",
                client.deframer_buffer.capacity()
            );
        }
    }

    #[test]
    fn full_record_in_pieces_after_release() {
        for version in versions() {
            let (mut client, mut server) = handshake(version);

            for round in 0..3 {
                assert_eq!(client.deframer_buffer.capacity(), 0, "{version:?} {round}");

                let plaintext = pattern(FULL_RECORD);
                server
                    .writer()
                    .write_all(&plaintext)
                    .unwrap();
                let wire = send(&mut server);
                // One record of 16 KiB plus its overhead.
                assert!(wire.len() > FULL_RECORD + 5, "{version:?}: {}", wire.len());
                assert_eq!(
                    usize::from(u16::from_be_bytes([wire[3], wire[4]])) + 5,
                    wire.len()
                );

                // The header split, then pieces across the small first read.
                let pieces = [1, 4, 3, 4_093, 5_000, 1];
                let mut offset = 0;
                for piece in pieces {
                    let received = receive(&mut client, &wire[offset..offset + piece]);
                    assert!(received.is_empty(), "{version:?} {round}");
                    offset += piece;
                }
                assert!(client.deframer_buffer.capacity() >= wire.len());

                let received = receive(&mut client, &wire[offset..]);
                assert_eq!(received, plaintext, "{version:?} {round}");
            }
            assert_eq!(client.deframer_buffer.capacity(), 0, "{version:?}");
        }
    }

    #[test]
    fn a_sink_gets_the_plaintext_and_the_reader_nothing() {
        for version in versions() {
            let (mut client, mut server) = handshake(version);
            let plaintext = pattern(3 * FULL_RECORD + 100);
            server
                .writer()
                .write_all(&plaintext)
                .unwrap();
            let wire = send(&mut server);

            let mut sink = Sink::with_room(usize::MAX);
            let mut unread = &wire[..];
            while !unread.is_empty() {
                client.read_tls(&mut unread).unwrap();
                assert!(
                    !client
                        .process_new_packets_into(&mut sink)
                        .unwrap()
                );
                // Nothing was kept for the reader, and nothing allocated for it.
                assert!(client.received_plaintext.is_empty(), "{version:?}");
            }
            assert!(sink.data == plaintext, "{version:?}");
            assert_eq!(client.deframer_buffer.capacity(), 0, "{version:?}");
        }
    }

    #[test]
    fn a_record_the_sink_has_no_room_for_waits_behind_others_and_comes_in_parts_as_the_first() {
        for version in versions() {
            let (mut client, mut server) = handshake(version);
            let mut wire = Vec::new();
            for len in [400, 500, 600, 700] {
                server
                    .writer()
                    .write_all(&vec![len as u8; len])
                    .unwrap();
                wire.extend(send(&mut server));
            }
            assert_eq!(client.read_tls(&mut &wire[..]).unwrap(), wire.len());

            // Room for the first and the second to the byte.
            let mut sink = Sink::with_room(900);
            assert_eq!(client.process_new_packets_into(&mut sink), Ok(true));
            assert_eq!(sink.data.len(), 900, "{version:?}");
            assert!(client.received_plaintext.is_empty(), "{version:?}");

            // With no room nothing happens.
            let left = client.received_len();
            assert_eq!(
                client.process_new_packets_into(&mut Sink::with_room(0)),
                Ok(true)
            );
            assert_eq!(client.received_len(), left);

            // The third comes in parts, from where it lies: nothing is kept for the reader. The
            // rest of it makes no room for the fourth.
            let address = client.deframer_buffer.filled().as_ptr();
            for (room, part) in [(250, 250), (349, 349), (700, 1)] {
                let mut sink = Sink::with_room(room);
                assert_eq!(client.process_new_packets_into(&mut sink), Ok(true));
                assert_eq!(sink.data, vec![600u16 as u8; part], "{version:?}");
                assert!(client.received_plaintext.is_empty(), "{version:?}");
            }
            assert!(client.deframer_buffer.filled().as_ptr() > address);

            let mut sink = Sink::with_room(700);
            assert_eq!(client.process_new_packets_into(&mut sink), Ok(false));
            assert_eq!(sink.data, [700u16 as u8; 700], "{version:?}");
            assert_eq!(client.received_len(), 0);
            assert_eq!(client.deframer_buffer.capacity(), 0, "{version:?}");
        }
    }

    /// What a sink left of a record is neither lost nor overtaken, whatever is called next.
    #[test]
    fn what_a_sink_left_comes_first_whoever_takes_it() {
        type Between = fn(&mut ClientConnection);
        let between: [Between; 6] = [
            |_| {},
            |client| {
                client.process_new_packets().unwrap();
            },
            |client| {
                client.reader();
            },
            |client| {
                let error = client
                    .read_tls(&mut WouldBlock)
                    .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            },
            |client| {
                client.reclaim_receive_buffer().unwrap();
            },
            |client| {
                client.reclaim_receive_buffer().unwrap();
                client
                    .lend_receive_buffer(vec![0; 64 * 1024])
                    .unwrap();
            },
        ];
        for version in versions() {
            for (i, between) in between.iter().enumerate() {
                let (mut client, mut server) = handshake(version);
                let mut wire = Vec::new();
                for data in [&b"first, "[..], b"second, ", b"third"] {
                    server.writer().write_all(data).unwrap();
                    wire.extend(send(&mut server));
                }
                client
                    .lend_receive_buffer(vec![0; 64 * 1024])
                    .unwrap();
                client.read_tls(&mut &wire[..]).unwrap();
                let mut received = Vec::new();
                let mut sink = Sink::with_room(3);
                assert_eq!(client.process_new_packets_into(&mut sink), Ok(true));
                received.extend(sink.data);
                assert_eq!(received, b"fir", "{version:?} {i}");

                between(&mut client);
                let mut sink = Sink::with_room(2);
                assert_eq!(client.process_new_packets_into(&mut sink), Ok(true));
                received.extend(sink.data);
                assert_eq!(received, b"first", "{version:?} {i}");

                // The reader has the rest, and the sink what comes behind that.
                let mut rest = [0; 2];
                client
                    .reader()
                    .read_exact(&mut rest)
                    .unwrap();
                received.extend(rest);
                loop {
                    let mut sink = Sink::with_room(usize::MAX);
                    let stopped = client
                        .process_new_packets_into(&mut sink)
                        .unwrap();
                    received.extend(sink.data);
                    received.extend(read_out(&mut client));
                    if !stopped {
                        break;
                    }
                }
                assert_eq!(received, b"first, second, third", "{version:?} {i}");
            }
        }
    }

    #[test]
    fn a_read_of_the_length_told_brings_what_there_is_room_for() {
        for version in versions() {
            let (mut client, mut server) = handshake(version);
            server
                .writer()
                .write_all(&pattern(3 * FULL_RECORD))
                .unwrap();
            let wire = send(&mut server);
            let record = wire.len() / 3;

            for room in [0, 1, FULL_RECORD - 1, FULL_RECORD] {
                assert_eq!(client.read_len_for(room), record, "{version:?} {room}");
            }
            // Room for a little more than two records is room for a third small one.
            assert_eq!(
                client.read_len_for(2 * FULL_RECORD + 10),
                3 * record - FULL_RECORD + 10,
                "{version:?}"
            );

            // What was received of a record counts.
            client
                .lend_receive_buffer(vec![0; 64 * 1024])
                .unwrap();
            client
                .read_tls(&mut &wire[..record + 1_000])
                .unwrap();
            let mut sink = Sink::with_room(usize::MAX);
            assert_eq!(client.process_new_packets_into(&mut sink), Ok(false));
            assert_eq!(client.read_len_for(0), record - 1_000, "{version:?}");
            assert_eq!(
                client.read_len_for(2 * FULL_RECORD),
                2 * record - 1_000,
                "{version:?}"
            );
            client
                .read_tls(&mut &wire[record + 1_000..])
                .unwrap();
            assert_eq!(client.process_new_packets_into(&mut sink), Ok(false));
            assert!(sink.data == pattern(3 * FULL_RECORD), "{version:?}");

            // The largest record there can be, once its header has come.
            client
                .read_tls(&mut &[0x17, 0x03, 0x03, 0x47, 0xff][..])
                .unwrap();
            assert_eq!(client.process_new_packets_into(&mut sink), Ok(false));
            assert_eq!(client.read_len_for(0), 0x47ff, "{version:?}");
        }
    }

    #[test]
    fn what_came_before_an_error_or_the_end_is_handed_on() {
        for version in versions() {
            for ends_well in [true, false] {
                let (mut client, mut server) = handshake(version);
                server
                    .writer()
                    .write_all(&pattern(1_000))
                    .unwrap();
                let mut wire = send(&mut server);
                match ends_well {
                    true => server.send_close_notify(),
                    false => server
                        .writer()
                        .write_all(b"spoilt on its way")
                        .unwrap(),
                }
                wire.extend(send(&mut server));
                if !ends_well {
                    *wire.last_mut().unwrap() ^= 1;
                }

                client.read_tls(&mut &wire[..]).unwrap();
                let mut sink = Sink::with_room(usize::MAX);
                let result = client.process_new_packets_into(&mut sink);
                assert_eq!(sink.data, pattern(1_000), "{version:?} {ends_well}");
                match ends_well {
                    true => {
                        assert_eq!(result, Ok(false));
                        assert_eq!(
                            client
                                .reader()
                                .read(&mut [0; 1])
                                .unwrap(),
                            0
                        );
                    }
                    false => {
                        assert_eq!(result, Err(Error::DecryptError), "{version:?}");
                        // The connection stays broken, and gives nothing twice.
                        assert_eq!(
                            client.process_new_packets_into(&mut sink),
                            Err(Error::DecryptError)
                        );
                        assert_eq!(sink.data, pattern(1_000));
                    }
                }
            }
        }
    }

    #[test]
    fn a_lent_buffer_takes_several_records_a_read_and_comes_back() {
        for version in versions() {
            let (mut client, mut server) = handshake(version);
            let plaintext = pattern(3 * FULL_RECORD);
            server
                .writer()
                .write_all(&plaintext)
                .unwrap();
            let wire = send(&mut server);
            // Two records, and the beginning of the third.
            let first = wire.len() / 3 * 2 + 1_000;

            let buffer = vec![0u8; 64 * 1024];
            let address = buffer.as_ptr();
            client
                .lend_receive_buffer(buffer)
                .unwrap();
            assert_eq!(
                client
                    .read_tls(&mut &wire[..first])
                    .unwrap(),
                first,
                "{version:?}"
            );
            let mut sink = Sink::with_room(usize::MAX);
            client
                .process_new_packets_into(&mut sink)
                .unwrap();
            assert_eq!(sink.data.len(), 2 * FULL_RECORD, "{version:?}");

            let buffer = client.reclaim_receive_buffer().unwrap();
            assert_eq!((buffer.as_ptr(), buffer.len()), (address, 64 * 1024));
            assert!(
                client
                    .reclaim_receive_buffer()
                    .is_none()
            );
            // The connection has what is left, in no more than that takes.
            assert_eq!(client.deframer_buffer.filled().len(), 1_000);
            assert_eq!(client.deframer_buffer.capacity(), 1_000);

            // It goes on without a lent buffer as well as with one.
            let mut unread = &wire[first..];
            client
                .read_tls(&mut unread.by_ref().take(500))
                .unwrap();
            client
                .process_new_packets_into(&mut sink)
                .unwrap();
            client
                .lend_receive_buffer(buffer)
                .unwrap();
            assert_eq!(client.deframer_buffer.filled().len(), 1_500);
            client.read_tls(&mut unread).unwrap();
            client
                .process_new_packets_into(&mut sink)
                .unwrap();
            assert!(sink.data == plaintext, "{version:?}");
            let buffer = client.reclaim_receive_buffer().unwrap();
            assert_eq!(buffer.as_ptr(), address);
            assert_eq!(client.deframer_buffer.capacity(), 0, "{version:?}");
        }
    }

    #[test]
    fn a_buffer_that_is_of_no_use_comes_back_at_once() {
        let (mut client, mut server) = handshake(&version::TLS13);
        assert!(
            client
                .lend_receive_buffer(vec![0; MAX_WIRE_SIZE - 1])
                .is_err()
        );
        client
            .lend_receive_buffer(vec![0; MAX_WIRE_SIZE])
            .unwrap();
        assert!(
            client
                .lend_receive_buffer(vec![0; MAX_WIRE_SIZE])
                .is_err()
        );

        // Shorter than what the connection holds.
        client.reclaim_receive_buffer().unwrap();
        client
            .lend_receive_buffer(vec![0; 64 * 1024])
            .unwrap();
        server
            .writer()
            .write_all(&pattern(2 * FULL_RECORD))
            .unwrap();
        client
            .read_tls(&mut &send(&mut server)[..])
            .unwrap();
        client.reclaim_receive_buffer().unwrap();
        assert!(
            client
                .lend_receive_buffer(vec![0; MAX_WIRE_SIZE])
                .is_err()
        );
        let mut sink = Sink::with_room(usize::MAX);
        client
            .process_new_packets_into(&mut sink)
            .unwrap();
        assert_eq!(sink.data, pattern(2 * FULL_RECORD));
    }

    /// Whatever the reads, the room and the buffers: what was sent arrives, once and in order,
    /// with new keys on the way. A read as long as the connection tells leaves no record waiting.
    #[test]
    fn everything_arrives_whatever_the_reads_and_the_room() {
        for version in versions() {
            for reads in [
                Some(1_000),
                Some(5_000),
                Some(16_500),
                Some(64 * 1024),
                None,
            ] {
                for room in [1, 700, FULL_RECORD - 1, FULL_RECORD, 40_000, usize::MAX] {
                    for lend in [false, true] {
                        transfer(version, reads, room, lend);
                    }
                }
            }
        }
    }

    fn transfer(
        version: &'static SupportedProtocolVersion,
        reads: Option<usize>,
        room: usize,
        lend: bool,
    ) {
        let (mut client, mut server) = handshake(version);
        let mut sent = Vec::new();
        let mut wire = Vec::new();
        for (i, len) in [1, 2 * FULL_RECORD, 300, 0, 5_000, 1, FULL_RECORD + 9]
            .into_iter()
            .enumerate()
        {
            let data = vec![i as u8 + 1; len];
            server
                .writer()
                .write_all(&data)
                .unwrap();
            sent.extend(data);
            wire.extend(send(&mut server));
            if version == &version::TLS13 && i % 2 == 1 {
                server.refresh_traffic_keys().unwrap();
            }
        }
        server.send_close_notify();
        wire.extend(send(&mut server));

        let mut buffer = Some(vec![0u8; 64 * 1024]);
        let mut received = Vec::new();
        let mut unread = &wire[..];
        loop {
            // What is there already is processed before anything is read.
            let mut sink = Sink::with_room(room);
            let stopped = client
                .process_new_packets_into(&mut sink)
                .unwrap();
            assert!(sink.data.len() <= room);
            assert!(client.received_plaintext.is_empty());
            received.extend(sink.data);
            if stopped {
                assert!(reads.is_some() || room < FULL_RECORD, "{version:?} {room}");
                continue;
            }
            assert!(
                client
                    .deframer_buffer
                    .opened()
                    .is_empty()
            );
            if unread.is_empty() {
                break;
            }
            if lend {
                client
                    .lend_receive_buffer(buffer.take().unwrap())
                    .unwrap();
            }
            let read = reads.unwrap_or(client.read_len_for(Ord::min(room, 100_000)));
            client
                .read_tls(&mut unread.by_ref().take(read as u64))
                .unwrap();
            if lend {
                buffer = client.reclaim_receive_buffer();
            }
        }
        let what = (version, reads, room, lend);
        assert!(received == sent, "{what:?}");
        assert!(client.has_received_close_notify, "{what:?}");
        assert_eq!(client.deframer_buffer.capacity(), 0, "{what:?}");
    }

    /// Takes plaintext until it holds as much as it was given room for.
    struct Sink {
        data: Vec<u8>,
        most: usize,
    }

    impl Sink {
        fn with_room(most: usize) -> Self {
            Self {
                data: Vec::new(),
                most,
            }
        }
    }

    impl PlaintextSink for Sink {
        fn room(&self) -> usize {
            self.most - self.data.len()
        }

        fn put(&mut self, plaintext: &[u8]) {
            assert!(plaintext.len() <= self.room());
            self.data.extend_from_slice(plaintext);
        }
    }

    fn versions() -> Vec<&'static SupportedProtocolVersion> {
        #[allow(unused_mut)]
        let mut versions = vec![&version::TLS13];
        #[cfg(feature = "tls12")]
        versions.push(&version::TLS12);
        versions
    }

    fn handshake(
        version: &'static SupportedProtocolVersion,
    ) -> (ClientConnection, ServerConnection) {
        let provider = Arc::new(super::provider::default_provider());
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                &include_bytes!("../../../test-ca/rsa-2048/ca.der")[..],
            ))
            .unwrap();
        let client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_config = ServerConfig::builder_with_provider(provider)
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

        let mut client = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
        while client.is_handshaking() || server.is_handshaking() {
            deliver(&mut client, &mut server, &[usize::MAX]);
            deliver(&mut server, &mut client, &[usize::MAX]);
        }
        // TLS 1.3 session tickets.
        deliver(&mut server, &mut client, &[usize::MAX]);
        (client, server)
    }

    /// Moves everything `from` has to send into `to` in `pieces` (the last
    /// one repeated), and returns the plaintext `to` received.
    fn deliver(
        from: &mut impl DerefMut<Target = ConnectionCommon<impl SideData>>,
        to: &mut impl DerefMut<Target = ConnectionCommon<impl SideData>>,
        pieces: &[usize],
    ) -> Vec<u8> {
        let wire = send(from);
        let mut received = Vec::new();
        let mut offset = 0;
        let mut pieces = pieces.iter().copied();
        let mut piece = 0;
        while offset < wire.len() {
            piece = pieces.next().unwrap_or(piece);
            let end = Ord::min(wire.len(), offset.saturating_add(piece));
            received.extend(receive(to, &wire[offset..end]));
            offset = end;
        }
        received
    }

    /// Everything `from` has to send.
    fn send(from: &mut impl DerefMut<Target = ConnectionCommon<impl SideData>>) -> Vec<u8> {
        let mut wire = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut wire).unwrap();
        }
        wire
    }

    /// Reads `bytes` into `to` as a socket delivers them, processing after
    /// every read and reading out the plaintext, as tokio-rustls does.
    fn receive(
        to: &mut impl DerefMut<Target = ConnectionCommon<impl SideData>>,
        mut bytes: &[u8],
    ) -> Vec<u8> {
        let mut received = Vec::new();
        while !bytes.is_empty() {
            assert!(to.read_tls(&mut bytes).unwrap() > 0);
            to.process_new_packets().unwrap();
            received.extend(read_out(to));
        }
        received
    }

    /// The plaintext that is kept for `of`'s reader.
    fn read_out(of: &mut impl DerefMut<Target = ConnectionCommon<impl SideData>>) -> Vec<u8> {
        let mut received = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match of.reader().read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&chunk[..n]),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => panic!("{err}"),
            }
        }
        received
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i % 253) as u8)
            .collect()
    }

    /// A socket with nothing to read.
    struct WouldBlock;

    impl Read for WouldBlock {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }
}
