//! Command output kept for the result: the start and the end, the middle cut.

const OUTPUT_HEAD_BYTES: usize = 20_000;
const OUTPUT_TAIL_BYTES: usize = 10_000;
const OUTPUT_READ_LIMIT: usize = 8 * 1024 * 1024;

use std::io::Read;
use std::thread;

pub fn keep_head_and_tail(bytes: &[u8]) -> (String, bool) {
    if bytes.len() <= OUTPUT_HEAD_BYTES + OUTPUT_TAIL_BYTES {
        return (String::from_utf8_lossy(bytes).into_owned(), false);
    }
    let cut = bytes.len() - OUTPUT_HEAD_BYTES - OUTPUT_TAIL_BYTES;
    let text = format!(
        "{}\n\n[… {cut} bytes of output cut …]\n\n{}",
        String::from_utf8_lossy(&bytes[..OUTPUT_HEAD_BYTES]),
        String::from_utf8_lossy(&bytes[bytes.len() - OUTPUT_TAIL_BYTES..])
    );
    (text, true)
}


pub fn spawn_capture<R: Read + Send + 'static>(source: Option<R>) -> thread::JoinHandle<(String, bool)> {
    thread::spawn(move || {
        let mut all = Vec::new();
        if let Some(mut r) = source {
            let mut buf = [0u8; 8192];
            loop {
                match r.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) if all.len() < OUTPUT_READ_LIMIT => all.extend_from_slice(&buf[..n]),
                    Ok(_) => {}
                }
            }
        }
        keep_head_and_tail(&all)
    })
}

