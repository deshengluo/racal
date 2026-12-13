//! Asynchronous TCP listener with bounded admission and per-frame I/O.
//!
//! 作者：luodesheng 308189510@qq.com
//! 日期：2026-12-04

use std::future::Future;
use std::io;
use std::net::{SocketAddr, TcpListener as StdListener};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{self, Instant};

use crate::codec;
use crate::commands::{self, Deps};
use crate::config::{ServerConfig, MAX_HEAD_LENGTH};
use crate::error::{Error, Result};
use crate::logging;
use crate::protocol::{self, COMMAND_CODE_SIZE, FRAME_HEADER_SIZE};

const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

pub struct Server {
    listener: StdListener,
    config: ServerConfig,
    deps: Deps,
}

impl Server {
    pub fn bind(config: ServerConfig, deps: Deps) -> Result<Self> {
        config.validate_admission()?;
        if config.head_length > MAX_HEAD_LENGTH {
            return Err(Error::config(
                "head length leaves no room for response fields",
            ));
        }
        if config.timeout.is_zero() || Instant::now().checked_add(config.timeout).is_none() {
            return Err(Error::config(
                "frame timeout is outside the supported range",
            ));
        }
        let listener = bind_socket(config.listen, config.backlog)
            .map_err(|error| Error::io(format!("cannot bind {}: {error}", config.listen)))?;
        Ok(Self {
            listener,
            config,
            deps,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.listener
            .local_addr()
            .map_err(|error| Error::io(format!("cannot read local address: {error}")))
    }

    /// Stop accepting connections on shutdown, then finish writes already in progress.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        let address = self.local_addr()?;
        let Self {
            listener,
            config,
            deps,
        } = self;
        let listener = TcpListener::from_std(listener)
            .map_err(|error| Error::io(format!("cannot start async listener: {error}")))?;
        logging::info(
            "racal.server",
            &format!(
                "server started listen={address} timeout_seconds={} head_length={} max_connections={} backlog={}",
                config.timeout.as_secs(),
                config.head_length,
                config.max_connections,
                config.backlog,
            ),
        );

        let next_connection_id = AtomicU64::new(0);
        let (stop, stop_rx) = watch::channel(false);
        let mut clients = JoinSet::new();
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = clients.join_next(), if !clients.is_empty() => {}
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        while clients.try_join_next().is_some() {}
                        if clients.len() >= config.max_connections {
                            continue;
                        }
                        if stream.set_nodelay(true).is_err() {
                            continue;
                        }
                        let connection_id =
                            format!("{:08x}", next_connection_id.fetch_add(1, Relaxed) + 1);
                        let deps = deps.clone();
                        let config = config.clone();
                        let stop_rx = stop_rx.clone();
                        clients.spawn(handle_connection(
                            stream,
                            connection_id,
                            config,
                            deps,
                            stop_rx,
                        ));
                    }
                    Err(_) => {
                        time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    }
                }
            }
        }

        drop(listener);
        let _ = stop.send(true);
        let drained = time::timeout(SHUTDOWN_GRACE, async {
            while clients.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            clients.shutdown().await;
            logging::warn(
                "racal.server",
                "shutdown grace expired; closed remaining connections",
            );
        }
        logging::info("racal.server", "server stopped");
        Ok(())
    }
}

fn bind_socket(address: SocketAddr, backlog: i32) -> io::Result<StdListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(backlog)?;
    Ok(socket.into())
}

async fn handle_connection(
    stream: TcpStream,
    connection_id: String,
    config: ServerConfig,
    deps: Deps,
    mut stop: watch::Receiver<bool>,
) {
    let mut stream = BufReader::new(stream);
    while !*stop.borrow() {
        let deadline = Instant::now() + config.timeout;
        let frame = tokio::select! {
            biased;
            _ = stop.changed() => break,
            result = time::timeout_at(deadline, read_frame(&mut stream)) => result,
        };
        let payload = match frame {
            Ok(Ok(Some(payload))) => payload,
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => break,
        };

        if Instant::now() >= deadline {
            break;
        }
        let debug_enabled = logging::debug_enabled();
        let request_id = if debug_enabled {
            logging::next_request_id()
        } else {
            0
        };
        let length = payload.len();
        let code = if debug_enabled {
            safe_code(&payload, config.head_length)
        } else {
            String::new()
        };
        if debug_enabled {
            logging::debug_request(
                "racal.protocol",
                request_id,
                format_args!(
                    "racal request connection={connection_id} code={code} length={length} {}",
                    codec::format_data_field(&payload),
                ),
            );
        }
        // 处理结果日志沿用本帧的 ID，使接收记录与成功、业务错误或关闭原因可以关联。
        let processed = logging::with_request_id(request_id, || {
            commands::process(&payload, config.head_length, &deps)
        });
        let processed = match processed {
            Ok(processed) => processed,
            Err(error) => {
                if debug_enabled {
                    logging::debug_request(
                        "racal.protocol",
                        request_id,
                        format_args!(
                            "racal request connection={connection_id} code={code} length={length} outcome=close category={}",
                            error.category().as_str()
                        ),
                    );
                }
                break;
            }
        };
        if debug_enabled {
            let response = processed
                .frame
                .get(FRAME_HEADER_SIZE..)
                .unwrap_or(&processed.frame);
            let resp_code = safe_code(response, config.head_length);
            let response_field = codec::format_data_field(response);
            if let Some(error) = &processed.error {
                logging::debug_request(
                    "racal.protocol",
                    request_id,
                    format_args!(
                        "racal response connection={connection_id} code={resp_code} status={} outcome=error category={} length={} {response_field}",
                        protocol::STATUS_ERROR,
                        error.category().as_str(),
                        response.len(),
                    ),
                );
            } else {
                logging::debug_request(
                    "racal.protocol",
                    request_id,
                    format_args!(
                        "racal response connection={connection_id} code={resp_code} status={} outcome=ok length={} {response_field}",
                        protocol::STATUS_OK,
                        response.len(),
                    ),
                );
            }
        }

        // Wait for this write before reading another request, so a slow reader
        // cannot accumulate an unbounded queue of responses.
        if Instant::now() >= deadline {
            break;
        }
        match time::timeout_at(deadline, stream.get_mut().write_all(&processed.frame)).await {
            Ok(Ok(())) if Instant::now() < deadline => {}
            _ => break,
        }
    }
}

fn safe_code(payload: &[u8], head_length: usize) -> String {
    let Some(end) = head_length.checked_add(COMMAND_CODE_SIZE) else {
        return String::new();
    };
    let Some(code) = payload.get(head_length..end) else {
        return String::new();
    };
    code.iter()
        .map(|&byte| {
            if (0x20..=0x7E).contains(&byte) {
                char::from(byte)
            } else {
                '.'
            }
        })
        .collect()
}

async fn read_frame(stream: &mut BufReader<TcpStream>) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0; FRAME_HEADER_SIZE];
    let filled = stream.read(&mut header).await?;
    if filled == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut header[filled..]).await?;
    let length = protocol::decode_frame_length(&header)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

#[cfg(test)]
mod tests {
    use super::safe_code;

    #[test]
    fn safe_code_preserves_space_and_handles_short_payloads() {
        assert_eq!(safe_code(b"", 0), "");
        assert_eq!(safe_code(b"N", 0), "");
        assert_eq!(safe_code(b"HEADN", 4), "");
        assert_eq!(safe_code(b"N ", 0), "N ");
        assert_eq!(safe_code(&[0x00, b'C'], 0), ".C");
        assert_eq!(safe_code(&[b'A', 0x7F], 0), "A.");
        assert_eq!(safe_code(b"HEADNCbody", 4), "NC");
    }
}
