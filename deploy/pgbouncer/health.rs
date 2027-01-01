//! Succeeds if PgBouncer answers. Asks whether it speaks TLS, which is the one
//! question of the protocol that needs neither a user nor a database.

use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    time::Duration,
};

/// The length of the message, and the code of an `SSLRequest`.
const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];

fn main() -> io::Result<()> {
    let timeout = Duration::from_secs(2);
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 6432));
    let mut connection = TcpStream::connect_timeout(&address, timeout)?;
    connection.set_read_timeout(Some(timeout))?;
    connection.write_all(&SSL_REQUEST)?;
    let mut answer = [0];
    connection.read_exact(&mut answer)?;
    match answer {
        [b'N'] => Ok(()),
        _ => Err(io::Error::other("unexpected answer")),
    }
}
