//! Real TCP tests for framing, connection lifecycle and shutdown.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

use racal_server_rust::commands::Deps;
use racal_server_rust::config::ServerConfig;
use racal_server_rust::keys::{KeyStore, MASTER_KEY_LEN, MASTER_KEY_TYPES};
use racal_server_rust::random::DeterministicSource;
use racal_server_rust::server::Server;

struct TestServer {
    address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl TestServer {
    fn start(timeout: Duration, head_length: usize) -> Self {
        Self::with_limit(timeout, head_length, 4096)
    }

    fn with_limit(timeout: Duration, head_length: usize, max_connections: usize) -> Self {
        let config = ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            timeout,
            head_length,
            max_connections,
            ..ServerConfig::default()
        };
        let deps = Deps::new(
            Arc::new(synthetic_store()),
            Arc::new(DeterministicSource::new()),
        );
        let server = Server::bind(config, deps).unwrap();
        let address = server.local_addr().unwrap();
        let (stop, done) = oneshot::channel();
        let handle = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(server.run(async {
                    let _ = done.await;
                }))
                .unwrap();
        });
        Self {
            address,
            stop: Some(stop),
            handle: Some(handle),
        }
    }

    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(self.address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
    }

    fn shutdown(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(handle) = self.handle.take() {
            handle.join().unwrap();
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn synthetic_store() -> KeyStore {
    let mut store = KeyStore::new();
    for (index, code) in MASTER_KEY_TYPES.iter().enumerate() {
        let mut key = [0u8; MASTER_KEY_LEN];
        for (offset, byte) in key.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(16).wrapping_add(offset as u8);
        }
        store.insert_bytes(code, key).unwrap();
    }
    store
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn send_frame(stream: &mut TcpStream, payload: &[u8]) {
    stream.write_all(&frame(payload)).unwrap();
}

fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).unwrap();
    let length = usize::from(u16::from_be_bytes(head));
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).unwrap();
    body
}

fn assert_closed(stream: &mut TcpStream) {
    let mut byte = [0u8; 1];
    match stream.read(&mut byte) {
        Ok(0) => {}
        Ok(read) => panic!("expected EOF, read {read} byte(s)"),
        Err(error)
            if error.kind() == std::io::ErrorKind::ConnectionReset
                || error.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(error) => panic!("expected EOF, got {error}"),
    }
}

#[test]
fn long_connection_handles_multiple_frames_and_errors() {
    let server = TestServer::start(Duration::from_secs(2), 0);
    let mut stream = server.connect();

    for (request, want) in [
        (&b"NC"[..], &b"ND00"[..]),
        (&b"NO"[..], &b"NP00"[..]),
        (&b"ZZ"[..], &b"Z[15"[..]),
        (&b"A0"[..], &b"A115"[..]),
        (&b"A6999"[..], &b"A715"[..]),
        (&b"NC"[..], &b"ND00"[..]),
    ] {
        send_frame(&mut stream, request);
        assert_eq!(read_frame(&mut stream), want);
    }
}

#[test]
fn fragmented_and_coalesced_frames() {
    let server = TestServer::start(Duration::from_secs(2), 0);
    let mut stream = server.connect();

    let bytes = frame(b"NC");
    for byte in &bytes {
        stream.write_all(&[*byte]).unwrap();
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(read_frame(&mut stream), b"ND00");

    let mut combined = frame(b"NC");
    combined.extend_from_slice(&frame(b"NO"));
    stream.write_all(&combined).unwrap();
    assert_eq!(read_frame(&mut stream), b"ND00");
    assert_eq!(read_frame(&mut stream), b"NP00");
}

#[test]
fn zero_oversized_and_missing_command_close_connection() {
    let server = TestServer::start(Duration::from_secs(2), 0);

    let mut zero = server.connect();
    zero.write_all(&[0x00, 0x00]).unwrap();
    assert_closed(&mut zero);

    let mut oversized = server.connect();
    oversized.write_all(&[0xff, 0xff]).unwrap();
    assert_closed(&mut oversized);

    let mut too_large = server.connect();
    too_large.write_all(&[0x80, 0x00]).unwrap();
    assert_closed(&mut too_large);

    let mut short = server.connect();
    send_frame(&mut short, b"N");
    assert_closed(&mut short);
}

#[test]
fn maximum_frame_payload_is_accepted() {
    let server = TestServer::start(Duration::from_secs(2), 0);
    let mut stream = server.connect();

    let mut payload = b"NC".to_vec();
    payload.resize(32767, 0);
    send_frame(&mut stream, &payload);
    assert_eq!(read_frame(&mut stream), b"ND00");
}

#[test]
fn half_frame_eof_closes_connection() {
    let server = TestServer::start(Duration::from_secs(2), 0);
    let mut stream = server.connect();
    stream.write_all(&[0x00, 0x04, b'N']).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    assert_closed(&mut stream);
}

#[test]
fn non_zero_head_is_echoed_as_raw_bytes() {
    let server = TestServer::start(Duration::from_secs(2), 4);
    let mut stream = server.connect();

    let head = [0x00, 0xff, b'A', b'B'];
    let mut payload = head.to_vec();
    payload.extend_from_slice(b"NC");
    stream.write_all(&frame(&payload)).unwrap();

    let mut want = head.to_vec();
    want.extend_from_slice(b"ND00");
    assert_eq!(read_frame(&mut stream), want);
}

#[test]
fn idle_connection_times_out() {
    let server = TestServer::start(Duration::from_millis(300), 0);
    let mut stream = server.connect();
    let started = Instant::now();
    assert_closed(&mut stream);
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(200),
        "closed too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "closed too late: {elapsed:?}"
    );
}

#[test]
fn fragmented_header_does_not_extend_the_round_deadline() {
    let server = TestServer::start(Duration::from_millis(1000), 0);
    let mut stream = server.connect();
    let mut first = [0u8; 1];
    // Read one byte of a fragmented length prefix slowly. The server must
    // close at the absolute deadline rather than restarting it per read.
    stream.write_all(&[0x00]).unwrap();
    thread::sleep(Duration::from_millis(700));
    let _ = stream.write_all(&[0x02]);

    let after_second = Instant::now();
    loop {
        match stream.read(&mut first) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                panic!("connection still open after the round deadline")
            }
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
            Err(error) => panic!("unexpected read error: {error}"),
        }
    }
    let elapsed = after_second.elapsed();
    assert!(
        elapsed < Duration::from_millis(700),
        "fragment renewed the deadline: {elapsed:?}"
    );
}

#[test]
fn shutdown_closes_active_connections() {
    let mut server = TestServer::start(Duration::from_secs(30), 0);
    let mut stream = server.connect();
    stream.write_all(&[0x00]).unwrap();
    server.shutdown();
    assert_closed(&mut stream);
}

#[test]
fn concurrent_connections_are_independent() {
    let server = TestServer::start(Duration::from_secs(2), 0);
    let mut handles = Vec::new();
    for _ in 0..4 {
        let address = server.address;
        handles.push(thread::spawn(move || {
            let mut stream = TcpStream::connect(address).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            for _ in 0..5 {
                send_frame(&mut stream, b"NC");
                assert_eq!(read_frame(&mut stream), b"ND00");
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
}

#[test]
fn bind_conflict_fails_and_port_can_be_reused_after_shutdown() {
    let server = TestServer::start(Duration::from_secs(2), 0);
    let address = server.address;
    let deps = Deps::new(
        Arc::new(synthetic_store()),
        Arc::new(DeterministicSource::new()),
    );
    let config = ServerConfig {
        listen: address,
        timeout: Duration::from_secs(2),
        head_length: 0,
        ..ServerConfig::default()
    };
    assert!(Server::bind(config.clone(), deps.clone()).is_err());

    drop(server);

    let mut rebound = None;
    for _ in 0..20 {
        match Server::bind(config.clone(), deps.clone()) {
            Ok(server) => {
                rebound = Some(server);
                break;
            }
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
    let rebound = rebound.expect("port was not reusable after shutdown");
    assert_eq!(rebound.local_addr().unwrap(), address);
}

#[test]
fn overloaded_listener_recovers_after_half_close() {
    let server = TestServer::with_limit(Duration::from_secs(2), 0, 1);
    let mut admitted = server.connect();
    send_frame(&mut admitted, b"NC");
    assert_eq!(read_frame(&mut admitted), b"ND00");
    assert_closed(&mut server.connect());

    send_frame(&mut admitted, b"NO");
    admitted.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_frame(&mut admitted), b"NP00");
    assert_closed(&mut admitted);

    let mut replacement = server.connect();
    send_frame(&mut replacement, b"NC");
    assert_eq!(read_frame(&mut replacement), b"ND00");
}
