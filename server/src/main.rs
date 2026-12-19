mod agent;
mod channel;
mod engine;
mod web;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const LIMIT: u64 = 16384;
fn token() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn uid() -> u32 {
    unsafe { libc::geteuid() }
}
fn guest() -> bool {
    fs::read_to_string("/proc/cmdline")
        .is_ok_and(|s| s.split_whitespace().any(|a| a == "gateway_lab=1"))
}
fn peer(role: &str) -> u32 {
    if guest() {
        match role {
            "engine" => 1101,
            "web" => 1102,
            _ => 0,
        }
    } else {
        uid()
    }
}
fn check(stream: &UnixStream, role: &str) -> Result<()> {
    use std::os::fd::AsRawFd;
    let mut creds: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of_val(&creds) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut creds as *mut libc::ucred).cast(),
            &mut size,
        )
    } != 0
    {
        return Err("peer credentials".into());
    }
    if creds.uid != peer(role) {
        return Err("unexpected peer".into());
    }
    Ok(())
}
fn bind(path: &str, role: &str) -> Result<UnixListener> {
    if Path::new(path).exists() {
        if UnixStream::connect(path).is_ok() {
            return Err("already running".into());
        }
        fs::remove_file(path)?;
    }
    let l = UnixListener::bind(path)?;
    if guest() {
        std::os::unix::fs::chown(path, None, Some(peer(role)))?;
    }
    fs::set_permissions(
        path,
        fs::Permissions::from_mode(if guest() { 0o660 } else { 0o600 }),
    )?;
    Ok(l)
}
fn read(stream: &UnixStream, timeout: u64) -> Result<Value> {
    stream.set_read_timeout(Some(Duration::from_secs(timeout)))?;
    let mut b = Vec::new();
    stream.take(LIMIT + 1).read_to_end(&mut b)?;
    if b.len() as u64 > LIMIT {
        return Err("frame too large".into());
    }
    Ok(serde_json::from_slice(&b)?)
}
fn rpc(role: &str, v: Value) -> Result<Value> {
    let mut s = UnixStream::connect(format!("{role}/rpc"))?;
    check(&s, role)?;
    s.set_write_timeout(Some(Duration::from_secs(2)))?;
    let body = serde_json::to_vec(&v)?;
    if role == "agent" {
        channel::send(&mut s, &body)?
    } else {
        s.write_all(&body)?
    }
    s.shutdown(std::net::Shutdown::Write)?;
    read(&s, 12)
}
fn serve(mut s: UnixStream, role: &str, handler: impl FnOnce(Value) -> Result<Value>) {
    let r = check(&s, role)
        .and_then(|_| {
            if role == "engine" {
                channel::receive(&s)
            } else {
                read(&s, 1)
            }
        })
        .and_then(handler)
        .unwrap_or_else(|_| json!({"error":"rejected"}));
    let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
    let _ = s.write_all(r.to_string().as_bytes());
}
fn main() -> Result<()> {
    unsafe {
        libc::umask(0o077);
    }
    let role = env::args()
        .nth(1)
        .ok_or("choose init, agent, engine, web or recover")?;
    if uid() == 0 && !guest() {
        return Err("root forbidden outside isolated guest".into());
    }
    match role.as_str() {
        "init" | "recover" if uid() == peer("engine") => engine::init(role == "recover"),
        "agent" if uid() == peer("agent") => agent::run(),
        "engine" if uid() == peer("engine") => engine::run(),
        "web" if uid() != 0 && uid() == peer("web") => web::run(),
        _ => Err("role denied".into()),
    }
}
