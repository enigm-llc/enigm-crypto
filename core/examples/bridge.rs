//! Runs the core for another process, for tests of the TypeScript layer.
//!
//! Reads requests from standard input (operation as two bytes, length as four, then the
//! arguments) and writes answers to standard output (status as one byte, length as four,
//! then the result). All integers are big-endian.

use std::io::{Read, Write};

use ecpqai_core::api::{self, Session};

fn main() -> std::io::Result<()> {
    let (mut input, mut output) = (std::io::stdin().lock(), std::io::stdout().lock());
    let mut session = Session::default();
    loop {
        let mut head = [0u8; 6];
        if input.read_exact(&mut head).is_err() {
            return Ok(());
        }
        let mut arguments = vec![0u8; u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize];
        input.read_exact(&mut arguments)?;
        let (status, result) = match api::call(&mut session, u16::from_be_bytes([head[0], head[1]]), &arguments) {
            Ok(result) => (0, result),
            Err(error) => (api::status(error), Vec::new()),
        };
        output.write_all(&[status])?;
        output.write_all(&(result.len() as u32).to_be_bytes())?;
        output.write_all(&result)?;
        output.flush()?;
    }
}
