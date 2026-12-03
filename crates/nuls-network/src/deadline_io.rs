//! Socket inactivity timeouts clamped to a monotonic operation deadline.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

pub(crate) const OPERATION_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn operation_deadline(outer: Option<Instant>) -> Instant {
    let deadline = Instant::now() + OPERATION_TIMEOUT;
    outer.map_or(deadline, |outer| outer.min(deadline))
}

pub(crate) struct DeadlineTcpStream {
    stream: TcpStream,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    deadline: Option<Instant>,
}

impl DeadlineTcpStream {
    pub(crate) fn new(stream: TcpStream) -> io::Result<Self> {
        Ok(Self {
            read_timeout: stream.read_timeout()?,
            write_timeout: stream.write_timeout()?,
            stream,
            deadline: None,
        })
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub(crate) fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    pub(crate) fn check_deadline(&self) -> io::Result<()> {
        self.timeout(None).map(|_| ())
    }

    fn timeout(&self, inactivity: Option<Duration>) -> io::Result<Option<Duration>> {
        let Some(deadline) = self.deadline else {
            return Ok(inactivity);
        };
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "peer operation deadline expired")
            })?;
        Ok(Some(
            inactivity.map_or(remaining, |timeout| timeout.min(remaining)),
        ))
    }
}

impl Read for DeadlineTcpStream {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        self.stream
            .set_read_timeout(self.timeout(self.read_timeout)?)?;
        let result = crate::inbound_work::with_callback_io(|| self.stream.read(output));
        // Reject completion after the deadline, even if the OS rounded its timeout up.
        self.timeout(self.read_timeout)?;
        result
    }
}

impl Write for DeadlineTcpStream {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        self.stream
            .set_write_timeout(self.timeout(self.write_timeout)?)?;
        let result = crate::inbound_work::with_callback_io(|| self.stream.write(input));
        self.timeout(self.write_timeout)?;
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        self.timeout(self.write_timeout)?;
        crate::inbound_work::with_callback_io(|| self.stream.flush())
    }
}
