//! Short wall-clock regressions for operation deadlines and socket reuse.

use super::*;
use crate::{MessageCodec, MessagePayload, PingMessage, DEFAULT_MAGIC_NUMBER};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    for stream in [&client, &server] {
        stream
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        stream.set_nodelay(true).unwrap();
    }
    (client, server)
}

fn context() -> TransportContext {
    TransportContext::new(
        DEFAULT_MAGIC_NUMBER,
        1,
        NulsHash::from_bytes([0x42; NulsHash::LENGTH]),
        3,
        3,
        SECURE_TRANSPORT_VERSION,
    )
}

fn noise_socket_pair() -> (SecureSocket, SecureSocket) {
    let initiator = NoiseStaticKeypair::generate().unwrap();
    let responder = NoiseStaticKeypair::generate().unwrap();
    let (send_session, receive_session) =
        perform_handshake_in_memory(&initiator, &responder, context()).unwrap();
    let (send_tcp, receive_tcp) = tcp_pair();
    (
        SecureSocket::new(
            DeadlineTcpStream::new(send_tcp).unwrap(),
            send_session,
            PeerId([1; NulsHash::LENGTH]),
        ),
        SecureSocket::new(
            DeadlineTcpStream::new(receive_tcp).unwrap(),
            receive_session,
            PeerId([2; NulsHash::LENGTH]),
        ),
    )
}

fn assert_bounded(start: Instant) {
    assert!(
        start.elapsed() < Duration::from_millis(600),
        "read exceeded its absolute deadline"
    );
}

#[test]
fn preauthentication_byte_trickle_cannot_extend_handshake_deadline() {
    let (mut sender, receiver) = tcp_pair();
    let sender = thread::spawn(move || {
        if sender.write_all(&64u16.to_be_bytes()).is_err() {
            return;
        }
        for _ in 0..64 {
            if sender.write_all(&[0]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
    });
    let identity = TransportIdentity::new(
        KeyPair::from_pq_high_seed([7; 32]),
        NoiseStaticKeypair::generate().unwrap(),
    )
    .unwrap();
    let mut receiver = DeadlineTcpStream::new(receiver).unwrap();
    receiver.set_deadline(Some(Instant::now() + Duration::from_millis(75)));
    let start = Instant::now();
    assert!(SecureSocket::accept_with_deadline(receiver, context(), &identity).is_err());
    assert_bounded(start);
    sender.join().unwrap();
}

#[test]
fn ciphertext_frame_trickle_expires_before_inactivity_timeout() {
    let (mut sender, mut receiver) = noise_socket_pair();
    let mut ciphertext = Vec::new();
    sender
        .session
        .write_frame(&mut ciphertext, &1u32.to_be_bytes())
        .unwrap();
    sender
        .session
        .write_frame(&mut ciphertext, &[0x42])
        .unwrap();
    let sender = thread::spawn(move || {
        for byte in ciphertext {
            if sender.stream.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
    });
    receiver.set_deadline(Some(Instant::now() + Duration::from_millis(75)));
    let start = Instant::now();
    assert!(receiver.read_record().is_err());
    assert_bounded(start);
    drop(receiver);
    sender.join().unwrap();
}

#[test]
fn one_secure_record_deadline_spans_all_of_its_frames() {
    let (mut sender, mut receiver) = noise_socket_pair();
    let sender = thread::spawn(move || {
        if sender
            .session
            .write_frame(&mut sender.stream, &12u32.to_be_bytes())
            .is_err()
        {
            return;
        }
        for _ in 0..12 {
            if sender
                .session
                .write_frame(&mut sender.stream, &[0x42])
                .is_err()
            {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
    });
    receiver.set_deadline(Some(Instant::now() + Duration::from_millis(75)));
    let start = Instant::now();
    assert!(receiver.read_record().is_err());
    assert_bounded(start);
    drop(receiver);
    sender.join().unwrap();
}

#[test]
fn one_application_message_deadline_spans_multiple_secure_records() {
    let (mut sender, mut receiver) = noise_socket_pair();
    let codec = MessageCodec::new(DEFAULT_MAGIC_NUMBER);
    let payload = MessagePayload::Ping(PingMessage { random_code: 123 });
    let frame = codec.encode(&payload).unwrap();
    let sender = thread::spawn(move || {
        for byte in frame {
            if sender.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
    });
    let deadline = Instant::now() + Duration::from_millis(75);
    receiver.set_deadline(Some(deadline));
    let start = Instant::now();
    assert!(crate::read_message(&mut receiver, &codec).is_err());
    assert_eq!(
        receiver.deadline(),
        Some(deadline),
        "record/message scopes lost the outer deadline"
    );
    assert_bounded(start);
    drop(receiver);
    sender.join().unwrap();
}

#[test]
fn completed_application_messages_restore_deadlines_for_socket_reuse() {
    let (mut sender, mut receiver) = noise_socket_pair();
    let codec = MessageCodec::new(DEFAULT_MAGIC_NUMBER);
    for random_code in [11, 22] {
        let payload = MessagePayload::Ping(PingMessage { random_code });
        crate::write_message(&mut sender, &codec, &payload).unwrap();
        assert_eq!(crate::read_message(&mut receiver, &codec).unwrap(), payload);
        assert_eq!(receiver.deadline(), None);
        assert_eq!(sender.deadline(), None);
    }
}

#[test]
fn noise_and_pq_handshake_retains_the_outer_application_handshake_deadline() {
    let initiator_identity = TransportIdentity::new(
        KeyPair::from_pq_high_seed([8; 32]),
        NoiseStaticKeypair::generate().unwrap(),
    )
    .unwrap();
    let responder_identity = TransportIdentity::new(
        KeyPair::from_pq_high_seed([9; 32]),
        NoiseStaticKeypair::generate().unwrap(),
    )
    .unwrap();
    let (initiator_tcp, responder_tcp) = tcp_pair();
    // This case verifies that a successful PQ handshake preserves its outer
    // deadline, rather than testing the helper's short inactivity timeout.
    // Keep inactivity above the outer deadline so parallel PQ work cannot
    // trigger the unrelated 200 ms timeout while either peer computes a proof.
    for stream in [&initiator_tcp, &responder_tcp] {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let responder = thread::spawn(move || {
        let mut tcp = DeadlineTcpStream::new(responder_tcp).unwrap();
        tcp.set_deadline(Some(deadline));
        let mut socket =
            SecureSocket::accept_with_deadline(tcp, context(), &responder_identity).unwrap();
        assert_eq!(socket.deadline(), Some(deadline));
        let codec = MessageCodec::new(DEFAULT_MAGIC_NUMBER);
        let payload = crate::read_message(&mut socket, &codec).unwrap();
        assert_eq!(socket.deadline(), Some(deadline));
        socket.set_deadline(None);
        assert_eq!(socket.deadline(), None);
        payload
    });
    let mut tcp = DeadlineTcpStream::new(initiator_tcp).unwrap();
    tcp.set_deadline(Some(deadline));
    let mut socket =
        SecureSocket::connect_with_deadline(tcp, context(), &initiator_identity).unwrap();
    assert_eq!(socket.deadline(), Some(deadline));
    let codec = MessageCodec::new(DEFAULT_MAGIC_NUMBER);
    let payload = MessagePayload::Ping(PingMessage { random_code: 42 });
    crate::write_message(&mut socket, &codec, &payload).unwrap();
    assert_eq!(socket.deadline(), Some(deadline));
    socket.set_deadline(None);
    assert_eq!(responder.join().unwrap(), payload);
}

#[test]
fn expired_deadline_is_checked_even_when_decrypted_bytes_are_buffered() {
    let (mut sender, mut receiver) = noise_socket_pair();
    sender.write_all(&[1, 2]).unwrap();
    let mut byte = [0];
    receiver.read_exact(&mut byte).unwrap();
    receiver.set_deadline(Some(Instant::now() - Duration::from_millis(1)));
    assert_eq!(
        receiver.read(&mut byte).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}

#[test]
fn absolute_deadline_preserves_a_shorter_socket_inactivity_timeout() {
    let (_sender, receiver) = tcp_pair();
    receiver
        .set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    let mut receiver = DeadlineTcpStream::new(receiver).unwrap();
    receiver.set_deadline(Some(Instant::now() + Duration::from_secs(1)));
    let start = Instant::now();
    assert!(receiver.read(&mut [0]).is_err());
    assert!(start.elapsed() < Duration::from_millis(500));
}
