use std::io::Read;
use std::time::Duration;

use super::*;
use crate::pipe::BrowserPipe;

#[test]
fn a_browser_that_stops_reading_holds_no_sender_past_its_deadline() {
    // Nobody reads the pipe, and the command is larger than any pipe buffer.
    let (commands_in, to_browser) = std::io::pipe().unwrap();
    let writer = PipeWriter::start(to_browser).unwrap();
    let started = Instant::now();
    let limit = Duration::from_millis(200);
    let stuck = writer.write(vec![b'x'; 8 * 1024 * 1024], started + limit);
    assert_eq!(stuck.unwrap_err().kind(), io::ErrorKind::TimedOut);
    // The next sender waits for its own deadline only, not for the stuck write.
    let behind = writer.write(b"{}\0".to_vec(), Instant::now() + limit);
    assert_eq!(behind.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(5));
    drop(commands_in);
}

#[test]
fn a_command_sent_in_time_arrives_whole() {
    let (mut commands_in, to_browser) = std::io::pipe().unwrap();
    let writer = PipeWriter::start(to_browser).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    writer.write(b"{}\0".to_vec(), deadline).unwrap();
    drop(writer);
    let mut text = Vec::new();
    commands_in.read_to_end(&mut text).unwrap();
    assert_eq!(text, b"{}\0");
}

/// A pipe that takes no byte until its other end is dropped.
struct Stuck(Receiver<()>);

impl Write for Stuck {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        let _ = self.0.recv();
        Err(io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_pipe_that_timed_out_says_it_ended() {
    let (_answers_out, answers_in) = {
        let (reading, writing) = std::io::pipe().unwrap();
        (writing, reading)
    };
    let (_held, held) = channel();
    let pipe = BrowserPipe::open(answers_in, Stuck(held)).unwrap();
    assert!(!pipe.ended());
    assert!(pipe.wait_ready(Duration::from_millis(100)).is_err());
    assert!(pipe.ended());
}
