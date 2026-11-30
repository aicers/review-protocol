//! Stream ownership and the single bounded request/exchange path.
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};

use oinq::{
    ApplicationCode, Connection, RecvStream, SendStream,
    frame::{Frame, FramedReader, FramedWriter},
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, ReadBuf};

use super::{
    FrameLimit, OutcomeCertainty, SessionActivity, SessionError, SessionLifecycle, SessionOptions,
};

/// Registers one outgoing exchange unless the lifecycle is draining.
///
/// A closed lifecycle refused admission because close implies drain. Applications
/// that need the connection's transport error still receive it here: the
/// connection is inspected without opening a stream or taking an activity guard.
pub(super) fn admit(
    lifecycle: &SessionLifecycle,
    connection: &Connection,
) -> Result<SessionActivity, SessionError> {
    match lifecycle.try_admit() {
        Ok(activity) => Ok(activity),
        Err(error) => {
            if lifecycle.is_closed() {
                Err(SessionError::transport(
                    io::Error::new(io::ErrorKind::BrokenPipe, "session is closed"),
                    OutcomeCertainty::NotSent,
                )
                .on_connection(connection))
            } else {
                Err(error)
            }
        }
    }
}

/// Admits an accepted stream, or refuses it with the exchange-abort code.
///
/// A stream dequeued from the transport after drain won the ordering point is
/// reset and stopped explicitly, so the peer observes the same abort code as
/// any other abandoned exchange rather than an implicit finish on drop.
pub(super) fn admit_accepted(
    lifecycle: &SessionLifecycle,
    send: Option<&mut SendStream>,
    recv: &mut RecvStream,
) -> Result<SessionActivity, SessionError> {
    lifecycle.try_admit().inspect_err(|_| {
        if let Some(send) = send {
            let _ = send.reset(abort_code());
        }
        let _ = recv.stop(abort_code());
    })
}

/// The error an `accept` call returns once incoming acceptance has drained.
///
/// Both roles report it the same way. It is a local transport outcome, not
/// [`SessionError::Draining`], which describes only an outgoing refusal.
pub(super) fn acceptance_drained() -> SessionError {
    SessionError::transport(
        io::Error::new(
            io::ErrorKind::BrokenPipe,
            "incoming stream acceptance drained",
        ),
        OutcomeCertainty::NotSent,
    )
}

/// A receive stream that records how many bytes the framing layer consumed.
///
/// The counter lets drain distinguish a request read that stalled at a frame
/// boundary from one that had already consumed part of a header or payload.
pub(super) struct TrackedRecv {
    inner: RecvStream,
    bytes: Arc<AtomicU64>,
}

impl TrackedRecv {
    pub(super) fn new(inner: RecvStream, bytes: Arc<AtomicU64>) -> Self {
        Self { inner, bytes }
    }

    pub(super) fn into_inner(self) -> RecvStream {
        self.inner
    }
}

impl AsyncRead for TrackedRecv {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buffer.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(context, buffer);
        if matches!(result, Poll::Ready(Ok(()))) {
            let read = buffer.filled().len().saturating_sub(before);
            this.bytes
                .fetch_add(u64::try_from(read).unwrap_or(u64::MAX), Ordering::Relaxed);
        }
        result
    }
}

pub(crate) struct Exchange {
    connection: Connection,
    reader: Option<FramedReader<TrackedRecv>>,
    read_bytes: Arc<AtomicU64>,
    frame_start: u64,
    writer: Option<FramedWriter<SendStream>>,
    finishing: Option<SendStream>,
    limit: FrameLimit,
    read_ended: bool,
    pub(super) certainty: OutcomeCertainty,
}

impl Exchange {
    pub(super) fn new(
        send: SendStream,
        recv: RecvStream,
        limit: FrameLimit,
        connection: &Connection,
    ) -> Self {
        let read_bytes = Arc::new(AtomicU64::new(0));
        Self {
            connection: connection.clone(),
            finishing: None,
            limit,
            read_ended: false,
            reader: Some(FramedReader::new(
                TrackedRecv::new(recv, read_bytes.clone()),
                limit.wire(),
            )),
            read_bytes,
            frame_start: 0,
            writer: Some(FramedWriter::new(send, limit.wire())),
            certainty: OutcomeCertainty::NotSent,
        }
    }

    /// Whether a read consumed bytes since the last completed frame boundary.
    pub(super) fn buffered_since_boundary(&self) -> bool {
        self.read_bytes.load(Ordering::Relaxed) != self.frame_start
    }

    fn frame_error(
        &self,
        error: oinq::frame::FrameError,
        certainty: OutcomeCertainty,
    ) -> SessionError {
        SessionError::frame(error, certainty).on_connection(&self.connection)
    }

    fn transport_error(
        &self,
        error: impl std::error::Error + Send + Sync + 'static,
        certainty: OutcomeCertainty,
    ) -> SessionError {
        SessionError::transport(error, certainty).on_connection(&self.connection)
    }

    pub(super) fn start<T: Serialize>(&mut self, value: T) -> Result<(), SessionError> {
        self.writer
            .as_mut()
            .ok_or_else(|| SessionError::frame(oinq::frame::FrameError::Poisoned, self.certainty))?
            .start(value)
            .map_err(|e| self.frame_error(e, self.certainty))
    }

    pub(super) fn start_request<T: Serialize>(
        &mut self,
        code: u32,
        payload: T,
    ) -> Result<(), SessionError> {
        // A fixed byte array has no bincode length prefix; request codes are LE
        // even though bincode's standard integer encoding is variable length.
        self.start(crate::wire::request(code, payload))
    }

    pub(super) async fn flush(&mut self) -> Result<(), SessionError> {
        self.certainty = OutcomeCertainty::Unknown;
        let result = self
            .writer
            .as_mut()
            .ok_or_else(|| SessionError::frame(oinq::frame::FrameError::Poisoned, self.certainty))?
            .flush()
            .await;
        if let Err(e) = result {
            self.abort();
            return Err(self.frame_error(e, self.certainty));
        }
        Ok(())
    }

    pub(super) async fn frame(&mut self) -> Result<Frame, SessionError> {
        self.next_frame().await?.ok_or_else(|| {
            self.abort();
            self.transport_error(
                std::io::Error::from(std::io::ErrorKind::UnexpectedEof),
                self.certainty,
            )
        })
    }

    #[cfg(feature = "client")]
    pub(super) async fn frame_for_package(&mut self) -> Result<Frame, SessionError> {
        if let Some(frame) = self.package_frame().await? {
            Ok(frame)
        } else {
            self.read_ended = true;
            self.stop_reader();
            Err(self.transport_error(
                std::io::Error::from(std::io::ErrorKind::UnexpectedEof),
                self.certainty,
            ))
        }
    }

    #[cfg(feature = "client")]
    async fn package_frame(&mut self) -> Result<Option<Frame>, SessionError> {
        let result = self
            .reader
            .as_mut()
            .ok_or_else(|| SessionError::frame(oinq::frame::FrameError::Poisoned, self.certainty))?
            .read()
            .await;
        match result {
            Ok(frame) => {
                self.frame_start = self.read_bytes.load(Ordering::Relaxed);
                Ok(frame)
            }
            Err(error) => {
                self.read_ended = true;
                self.stop_reader();
                Err(self.frame_error(error, self.certainty))
            }
        }
    }

    #[cfg(feature = "client")]
    fn stop_reader(&mut self) {
        if let Some(reader) = self.reader.take() {
            let _ = reader.into_inner().into_inner().stop(abort_code());
        }
    }

    pub(super) async fn next_frame(&mut self) -> Result<Option<Frame>, SessionError> {
        if self.read_ended {
            return Ok(None);
        }
        let result = self
            .reader
            .as_mut()
            .ok_or_else(|| SessionError::frame(oinq::frame::FrameError::Poisoned, self.certainty))?
            .read()
            .await;
        match result {
            Ok(frame) => {
                self.frame_start = self.read_bytes.load(Ordering::Relaxed);
                Ok(frame)
            }
            Err(e) => {
                self.abort();
                Err(self.frame_error(e, self.certainty))
            }
        }
    }

    pub(super) fn cancel(&mut self) {
        self.abort();
    }

    #[cfg(feature = "server")]
    pub(super) fn start_raw(&mut self, bytes: &[u8]) -> Result<(), SessionError> {
        self.writer
            .as_mut()
            .ok_or_else(|| SessionError::frame(oinq::frame::FrameError::Poisoned, self.certainty))?
            .start_raw(bytes)
            .map_err(|e| self.frame_error(e, self.certainty))
    }

    #[cfg(feature = "client")]
    pub(super) fn recycle_bytes(&mut self, bytes: Vec<u8>) -> Result<(), SessionError> {
        self.reader
            .as_mut()
            .ok_or_else(|| SessionError::frame(oinq::frame::FrameError::Poisoned, self.certainty))?
            .recycle(bytes)
            .map_err(|e| self.frame_error(e, self.certainty))
    }

    pub(super) fn recycle(&mut self, frame: Frame) -> Result<(), SessionError> {
        self.reader
            .as_mut()
            .ok_or_else(|| SessionError::frame(oinq::frame::FrameError::Poisoned, self.certainty))?
            .recycle(frame.into_bytes())
            .map_err(|e| self.frame_error(e, self.certainty))
    }

    pub(super) async fn receive<T: DeserializeOwned>(&mut self) -> Result<T, SessionError> {
        self.receive_as(Decoding::Prefix).await
    }

    async fn receive_as<T: DeserializeOwned>(
        &mut self,
        decoding: Decoding,
    ) -> Result<T, SessionError> {
        let frame = self.frame().await?;
        let bytes = frame.as_bytes();
        let result = super::decode::decode(bytes, &super::decode::Budget::new(self.limit.get()))
            .and_then(|(value, consumed)| {
                let trailing = bytes.len().saturating_sub(consumed);
                if decoding == Decoding::Exact && trailing != 0 {
                    Err(SessionError::malformed(format!(
                        "{trailing} unexpected trailing bytes after the payload"
                    )))
                } else {
                    Ok(value)
                }
            })
            .map_err(|e| e.within(self.certainty));
        self.recycle(frame)?;
        if result.is_err() {
            self.abort();
        }
        result
    }

    #[cfg(feature = "server")]
    pub(super) async fn finish_and_wait(&mut self) -> Result<(), SessionError> {
        if let Some(writer) = self.writer.take() {
            self.finishing = Some(writer.into_inner());
        }
        if let Some(send) = self.finishing.as_mut() {
            send.finish().map_err(|e| {
                SessionError::transport(e, self.certainty).on_connection(&self.connection)
            })?;
            send.stopped().await.map_err(|e| {
                SessionError::transport(e, self.certainty).on_connection(&self.connection)
            })?;
        }
        self.finishing.take();
        self.finish()
    }

    pub(super) fn complete(&mut self) {
        // The caller has determined the outcome. A failure to queue FIN must
        // not replace it with a transport failure.
        let _ = self.finish();
    }

    pub(super) fn finish(&mut self) -> Result<(), SessionError> {
        if let Some(writer) = self.writer.take() {
            let mut send = writer.into_inner();
            if let Err(e) = send.finish() {
                let _ = send.reset(abort_code());
                self.abort();
                return Err(
                    SessionError::transport(e, self.certainty).on_connection(&self.connection)
                );
            }
        }
        if let Some(reader) = self.reader.take() {
            // No additional response is part of this exchange.
            let _ = reader.into_inner().into_inner().stop(abort_code());
        }
        Ok(())
    }

    pub(super) fn set_limits(&mut self, read_limit: FrameLimit, write_limit: FrameLimit) {
        // Called only at known frame boundaries, never across a suspended read.
        self.limit = read_limit;
        if let Some(reader) = self.reader.take() {
            self.reader = Some(FramedReader::new(reader.into_inner(), read_limit.wire()));
        }
        if let Some(writer) = self.writer.take() {
            self.writer = Some(FramedWriter::new(writer.into_inner(), write_limit.wire()));
        }
    }

    fn abort(&mut self) {
        if let Some(mut send) = self.finishing.take() {
            let _ = send.reset(abort_code());
        }
        if let Some(writer) = self.writer.take() {
            let _ = writer.into_inner().reset(abort_code());
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.into_inner().into_inner().stop(abort_code());
        }
    }
}

fn abort_code() -> ApplicationCode {
    ApplicationCode::new(1).expect("the reserved exchange-abort code fits 62 bits")
}

impl Drop for Exchange {
    fn drop(&mut self) {
        self.abort();
    }
}

/// How much of a response frame its value must consume.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Decoding {
    /// The value may be followed by bytes that are ignored.
    Prefix,
    /// The value must consume the whole frame. The exclusion-list and watchlist
    /// pulls use this, so that a `0.49.0` peer's `HostNetworkGroup` reply,
    /// which starts with the same zero count as an empty item list when it
    /// has no explicit hosts, is refused rather than read as an empty list.
    /// It does not catch every `0.49.0` reply, so the pulls also check the
    /// handshake versions; see `types::NetworkListItem`.
    Exact,
}

pub(super) async fn unary<I: Serialize, O: DeserializeOwned>(
    lifecycle: &SessionLifecycle,
    connection: &Connection,
    options: &SessionOptions,
    code: u32,
    input: I,
) -> Result<O, SessionError> {
    unary_as(
        lifecycle,
        connection,
        options,
        code,
        input,
        Decoding::Prefix,
    )
    .await
}

pub(super) async fn unary_as<I: Serialize, O: DeserializeOwned>(
    lifecycle: &SessionLifecycle,
    connection: &Connection,
    options: &SessionOptions,
    code: u32,
    input: I,
    decoding: Decoding,
) -> Result<O, SessionError> {
    let _activity = admit(lifecycle, connection)?;
    let mut certainty = OutcomeCertainty::NotSent;
    let operation = async {
        let (send, recv) = connection
            .open_bi()
            .await
            .map_err(|e| SessionError::transport(e, certainty).on_connection(connection))?;
        let mut exchange = Exchange::new(send, recv, options.unary, connection);
        exchange.start_request(code, input)?;
        certainty = OutcomeCertainty::Unknown;
        exchange.flush().await?;
        let response: Result<O, String> = exchange.receive_as(decoding).await?;
        exchange.complete();
        response.map_err(SessionError::RemoteRejection)
    };
    if let Some(timeout) = options.operation_timeout {
        match tokio::time::timeout(timeout, operation).await {
            Ok(result) => result,
            Err(source) => Err(SessionError::Deadline {
                certainty,
                source: Some(source),
            }),
        }
    } else {
        operation.await
    }
}

#[cfg(feature = "server")]
pub(super) async fn send_only<I: Serialize>(
    lifecycle: &SessionLifecycle,
    connection: &Connection,
    options: &SessionOptions,
    code: u32,
    input: I,
) -> Result<(), SessionError> {
    let _activity = admit(lifecycle, connection)?;
    let mut certainty = OutcomeCertainty::NotSent;
    let operation = async {
        let (send, recv) = connection
            .open_bi()
            .await
            .map_err(|e| SessionError::transport(e, certainty).on_connection(connection))?;
        let mut exchange = Exchange::new(send, recv, options.unary, connection);
        exchange.start_request(code, input)?;
        certainty = OutcomeCertainty::Unknown;
        exchange.flush().await?;
        exchange.finish()
    };
    if let Some(timeout) = options.operation_timeout {
        match tokio::time::timeout(timeout, operation).await {
            Ok(result) => result,
            Err(source) => Err(SessionError::Deadline {
                certainty,
                source: Some(source),
            }),
        }
    } else {
        operation.await
    }
}
