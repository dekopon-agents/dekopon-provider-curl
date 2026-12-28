use crate::support::TestResult;
use dekopon_broker_host::asset::AssetInputs;
use dekopon_broker_protocol::Streams;
use std::{
    io::{self, Read},
    net::{TcpListener, TcpStream},
    os::{fd::OwnedFd, unix::net::UnixStream},
    sync::mpsc,
    thread,
    time::Duration,
};

pub const MAX_REQUEST_BYTES: u64 = 32_768;

pub fn streams() -> io::Result<(AssetInputs, UnixStream)> {
    let (stdout, peer) = UnixStream::pair()?;
    Ok((
        AssetInputs {
            streams: Some(Streams {
                stdin: None,
                stdout: OwnedFd::from(stdout),
            }),
            ..Default::default()
        },
        peer,
    ))
}

pub struct Server {
    received: mpsc::Receiver<Vec<u8>>,
    worker: thread::JoinHandle<io::Result<()>>,
}

impl Server {
    pub fn request(self, timeout: Duration) -> TestResult<Vec<u8>> {
        let request = self.received.recv_timeout(timeout);
        // On disconnect, report the worker's actual I/O error. On timeout it may
        // still be blocked in accept, so don't wait indefinitely for a join.
        if !matches!(request, Err(mpsc::RecvTimeoutError::Timeout)) {
            match self.worker.join() {
                Ok(result) => result?,
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        Ok(request?)
    }
}

pub fn serve(
    respond: impl FnOnce(&mut TcpStream) -> io::Result<()> + Send + 'static,
) -> io::Result<(String, Server)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let (tx, received) = mpsc::channel();
    let worker = thread::Builder::new().spawn(move || {
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = (&stream).take(MAX_REQUEST_BYTES);
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        while request.windows(4).all(|window| window != b"\r\n\r\n") {
            let count = reader.read(&mut buffer)?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete HTTP request",
                ));
            }
            request.extend_from_slice(&buffer[..count]);
        }
        tx.send(request).map_err(io::Error::other)?;
        respond(&mut stream)
    })?;
    Ok((address.to_string(), Server { received, worker }))
}
