use super::*;
// Include time suspended. The agent discards every trial on restart.
fn now() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: time is writable for the duration of this call.
    let ok = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) };
    assert_eq!(ok, 0, "CLOCK_BOOTTIME unavailable");
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
struct Revision {
    seq: u64,
    name: String,
    id: String,
}
struct Trial {
    rev: Revision,
    until: Duration,
}
#[derive(Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
enum Request {
    Status,
    Apply { base: u64, name: String, id: String },
    Confirm { id: String },
    Abort { id: String },
}
struct Agent {
    good: Revision,
    pending: Option<Trial>,
    vm: bool,
}
pub fn valid(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn save(path: &str, bytes: &[u8]) -> Result<()> {
    let tmp = format!("{path}.next");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(tmp, path)?;
    fs::File::open("agent")?.sync_all()?;
    Ok(())
}
impl Agent {
    fn load() -> Result<Self> {
        let good: Revision = match fs::read("agent/confirmed") {
            Ok(raw) => serde_json::from_slice(&raw)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let first = Revision {
                    seq: 0,
                    name: "gateway".into(),
                    id: String::new(),
                };
                save("agent/confirmed", &serde_json::to_vec(&first)?)?;
                first
            }
            Err(e) => return Err(e.into()),
        };
        if !valid(&good.name) {
            return Err("invalid recovery state".into());
        }
        let a = Self {
            good,
            pending: None,
            vm: guest(),
        };
        a.publish(&a.good.name)?;
        Ok(a)
    }
    fn observed(&self) -> Result<String> {
        Ok(fs::read_to_string(if self.vm {
            "/proc/sys/kernel/hostname"
        } else {
            "agent/identity"
        })?
        .trim()
        .to_owned())
    }
    fn publish(&self, name: &str) -> Result<()> {
        if self.vm {
            fs::write("/proc/sys/kernel/hostname", name)?
        } else {
            save("agent/identity", name.as_bytes())?
        }
        if self.observed()? != name {
            return Err("readback mismatch".into());
        }
        Ok(())
    }
    fn tick(&mut self) -> Result<()> {
        if self.pending.as_ref().is_some_and(|p| now() >= p.until) {
            self.publish(&self.good.name)?;
            self.pending = None;
        }
        Ok(())
    }
    fn request(&mut self, v: Value) -> Result<Value> {
        self.tick()?;
        let current = self.observed()?;
        let expect = self.pending.as_ref().map_or(&self.good, |p| &p.rev);
        let drift = current != expect.name;
        match serde_json::from_value(v)? {
            Request::Status => (),
            Request::Apply { base, name, id }
                if !drift
                    && self.pending.is_none()
                    && base == self.good.seq
                    && valid(&name)
                    && name != self.good.name
                    && id.len() == 64
                    && id.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                let until = now() + Duration::from_secs(180);
                let rev = Revision {
                    seq: base.checked_add(1).ok_or("revision overflow")?,
                    name: name.clone(),
                    id,
                };
                self.pending = Some(Trial { rev, until });
                if self.publish(&name).is_err() {
                    self.publish(&self.good.name)?;
                    self.pending = None;
                    return Err("apply failed".into());
                }
            }
            Request::Confirm { id }
                if !drift
                    && self
                        .pending
                        .as_ref()
                        .is_some_and(|p| p.rev.id == id && now() < p.until) =>
            {
                let rev = self.pending.as_ref().unwrap().rev.clone();
                save("agent/confirmed", &serde_json::to_vec(&rev)?)?;
                self.good = rev;
                self.pending = None;
            }
            Request::Abort { id } if self.pending.as_ref().is_some_and(|p| p.rev.id == id) => {
                self.publish(&self.good.name)?;
                self.pending = None;
            }
            _ => return Err("conflict".into()),
        }
        let observed = self.observed()?;
        let active = self.pending.as_ref().map_or(&self.good, |p| &p.rev);
        Ok(
            json!({"good":self.good,"observed":observed,"drift":observed!=active.name,"vm":self.vm,"pending":self.pending.as_ref().map(|p|json!({"id":p.rev.id,"remaining":p.until.saturating_sub(now()).as_millis().div_ceil(1000)}))}),
        )
    }
}
pub fn run() -> Result<()> {
    let l = bind("agent/rpc", "engine")?;
    let mut a = Agent::load()?;
    l.set_nonblocking(true)?;
    loop {
        a.tick()?;
        match l.accept() {
            Ok((s, _)) => serve(s, "engine", |v| a.request(v)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25))
            }
            Err(e) => return Err(e.into()),
        }
    }
}
#[test]
fn labels() {
    for x in [
        "",
        "-x",
        "x-",
        "x.y",
        "A",
        "../etc",
        "abc\n",
        &"a".repeat(64),
    ] {
        assert!(!valid(x))
    }
    assert!(valid("edge-2"))
}
