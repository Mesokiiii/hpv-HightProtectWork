//! In-memory bidirectional pipe channel for cross-module and unit testing.
//!
//! Models Windows Named Pipe full-duplex byte-stream semantics (`Read`/`Write`)
//! with cache-line-aligned queue state and clean EOF on peer drop.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex};

const MAX_PIPE_BUF: usize = 4 * 1024 * 1024;

#[repr(C, align(64))]
struct HalfPipeState {
    buf: VecDeque<u8>,
    writer_closed: bool,
    reader_closed: bool,
}

struct HalfPipe {
    state: Mutex<HalfPipeState>,
    cvar: Condvar,
}

impl HalfPipe {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(HalfPipeState {
                buf: VecDeque::with_capacity(4096),
                writer_closed: false,
                reader_closed: false,
            }),
            cvar: Condvar::new(),
        })
    }
}

/// One endpoint of a full-duplex [`MemoryPipeChannel`].
pub struct MemoryPipeEnd {
    rx: Arc<HalfPipe>,
    tx: Arc<HalfPipe>,
}

/// Pair of connected in-memory full-duplex endpoints (`client`, `server`).
pub struct MemoryPipeChannel {
    pub client: MemoryPipeEnd,
    pub server: MemoryPipeEnd,
}

impl MemoryPipeChannel {
    /// Creates a connected `(client, server)` full-duplex memory pipe channel.
    pub fn new() -> Self {
        let (client, server) = Self::pair();
        Self { client, server }
    }

    /// Creates a connected `(client, server)` endpoint tuple.
    pub fn pair() -> (MemoryPipeEnd, MemoryPipeEnd) {
        let c2s = HalfPipe::new();
        let s2c = HalfPipe::new();
        let client = MemoryPipeEnd { rx: Arc::clone(&s2c), tx: Arc::clone(&c2s) };
        let server = MemoryPipeEnd { rx: c2s, tx: s2c };
        (client, server)
    }

    /// Consumes the channel into `(client, server)` endpoints.
    pub fn split(self) -> (MemoryPipeEnd, MemoryPipeEnd) {
        (self.client, self.server)
    }
}

impl Default for MemoryPipeChannel {
    fn default() -> Self {
        Self::new()
    }
}

impl Read for MemoryPipeEnd {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut st = self.rx.state.lock().map_err(|_| io::Error::other("pipe poisoned"))?;
        while st.buf.is_empty() {
            if st.writer_closed {
                return Ok(0);
            }
            st = self.rx.cvar.wait(st).map_err(|_| io::Error::other("pipe poisoned"))?;
        }
        let mut count = 0;
        while count < out.len() {
            match st.buf.pop_front() {
                Some(b) => {
                    out[count] = b;
                    count += 1;
                }
                None => break,
            }
        }
        self.rx.cvar.notify_all();
        Ok(count)
    }
}

impl Write for MemoryPipeEnd {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let mut st = self.tx.state.lock().map_err(|_| io::Error::other("pipe poisoned"))?;
        if st.reader_closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "memory pipe closed"));
        }
        if st.buf.len().saturating_add(data.len()) > MAX_PIPE_BUF {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "memory pipe full"));
        }
        st.buf.extend(data);
        self.tx.cvar.notify_all();
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for MemoryPipeEnd {
    fn drop(&mut self) {
        if let Ok(mut st) = self.tx.state.lock() {
            st.writer_closed = true;
            self.tx.cvar.notify_all();
        }
        if let Ok(mut st) = self.rx.state.lock() {
            st.reader_closed = true;
            self.rx.cvar.notify_all();
        }
    }
}
