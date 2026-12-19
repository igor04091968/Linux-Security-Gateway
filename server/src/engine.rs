use super::*;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::Aead};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, time::Instant};
use zeroize::Zeroizing;
fn db() -> Result<Connection> {
    let c = Connection::open("engine/state.db")?;
    c.execute_batch("PRAGMA synchronous=FULL;
 CREATE TABLE IF NOT EXISTS users(login TEXT PRIMARY KEY,hash TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY,at INTEGER,actor TEXT,action TEXT,tx TEXT,digest TEXT);
 CREATE TABLE IF NOT EXISTS plans(id TEXT PRIMARY KEY,base INTEGER,name TEXT,owner TEXT,state TEXT);")?;
    Ok(c)
}
fn verify_log(c: &Connection) -> Result<()> {
    let mut previous = String::new();
    let mut query = c.prepare("SELECT seq,at,actor,action,tx,digest FROM audit ORDER BY seq")?;
    let mut rows = query.query([])?;
    let mut next = 1i64;
    while let Some(row) = rows.next()? {
        let seq: i64 = row.get(0)?;
        let at: i64 = row.get(1)?;
        let actor: String = row.get(2)?;
        let action: String = row.get(3)?;
        let tx: String = row.get(4)?;
        let digest: String = row.get(5)?;
        let expected = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&(&previous, at, actor, action, tx))?)
        );
        if seq != next || digest != expected {
            return Err("audit chain broken".into());
        }
        previous = digest;
        next += 1;
    }
    Ok(())
}
fn log(c: &Connection, actor: &str, event: &str, id: &str) -> Result<()> {
    let prev: String = c.query_row(
        "SELECT coalesce((SELECT digest FROM audit ORDER BY seq DESC LIMIT 1),'')",
        [],
        |r| r.get(0),
    )?;
    let at: i64 = c.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    let hash = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(prev, at, actor, event, id))?)
    );
    c.execute(
        "INSERT INTO audit(at,actor,action,tx,digest) VALUES(?,?,?,?,?)",
        params![at, actor, event, id, hash],
    )?;
    Ok(())
}
pub fn init(recover: bool) -> Result<()> {
    let _lock = lock()?;
    let mut c = db()?;
    let t = c.transaction()?;
    for login in if recover {
        &["admin"][..]
    } else {
        &["admin", "viewer"][..]
    } {
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut line)?;
        let pass = line.trim_end();
        if !(16..=128).contains(&pass.len()) {
            return Err("password must be 16 to 128 bytes".into());
        }
        let hash = Argon2::default()
            .hash_password(pass.as_bytes(), &SaltString::generate(&mut OsRng))
            .map_err(|_| "hash")?
            .to_string();
        let n = t.execute(
            if recover {
                "UPDATE users SET hash=?2 WHERE login=?1"
            } else {
                "INSERT INTO users VALUES(?1,?2)"
            },
            params![login, hash],
        )?;
        if n != 1 {
            return Err("no account".into());
        }
    }
    if !recover {
        channel::provision()?;
    }
    log(&t, "console", if recover { "recover" } else { "init" }, "")?;
    t.commit()?;
    Ok(())
}
fn lock() -> Result<fs::File> {
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open("engine/lock")?;
    f.try_lock()?;
    Ok(f)
}
fn archive(pass: &str, name: Option<&str>, data: &str) -> Result<String> {
    if !(16..=128).contains(&pass.len()) {
        return Err("passphrase".into());
    }
    let mut bytes = Vec::new();
    if name.is_some() {
        bytes.resize(40, 0);
        OsRng.fill_bytes(&mut bytes)
    } else {
        if !data.is_ascii() || !(114..=300).contains(&data.len()) || !data.len().is_multiple_of(2) {
            return Err("archive".into());
        }
        for i in (0..data.len()).step_by(2) {
            bytes.push(u8::from_str_radix(&data[i..i + 2], 16)?)
        }
    }
    let mut k = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(pass.as_bytes(), &bytes[..16], &mut *k)
        .map_err(|_| "key")?;
    let cipher = XChaCha20Poly1305::new((&*k).into());
    let nonce = (&bytes[16..40]).into();
    if let Some(name) = name {
        let sealed = cipher
            .encrypt(nonce, format!("gateway/v1/{name}").as_bytes())
            .map_err(|_| "seal")?;
        bytes.extend(sealed);
        Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
    } else {
        let clear = String::from_utf8(cipher.decrypt(nonce, &bytes[40..]).map_err(|_| "open")?)?;
        let name = clear
            .strip_prefix("gateway/v1/")
            .filter(|x| agent::valid(x))
            .ok_or("schema")?;
        Ok(name.to_owned())
    }
}
#[derive(Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
enum Action {
    Login { login: String, password: String },
    Logout,
    Status,
    Apply { base: u64, name: String },
    Confirm { id: String },
    Abort { id: String },
    Backup { pass: String },
    Restore { pass: String, data: String },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    session: String,
    action: Action,
}
struct Engine {
    db: Connection,
    sessions: HashMap<String, (String, Instant, Option<String>)>,
    failures: Vec<Instant>,
}
impl Engine {
    fn status(&mut self) -> Result<Value> {
        let s = rpc("agent", json!({"op":"Status"}))?;
        if s["good"]["seq"].as_u64().is_none() {
            return Err("offline".into());
        }
        let mut stmt = self
            .db
            .prepare("SELECT id FROM plans WHERE state='pending'")?;
        let ids = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        for id in ids {
            if s["pending"]["id"] == id {
                continue;
            }
            let result = if s["good"]["id"] == id {
                "committed"
            } else {
                "reverted"
            };
            let tx = self.db.transaction()?;
            tx.execute("UPDATE plans SET state=? WHERE id=?", params![result, id])?;
            log(&tx, "agent", result, &id)?;
            tx.commit()?;
        }
        Ok(s)
    }
    fn request(&mut self, v: Value) -> Result<Value> {
        let Envelope { session, action } = serde_json::from_value(v)?;
        self.sessions
            .retain(|_, (_, t, _)| t.elapsed().as_secs() < 900);
        if let Action::Login { login, password } = action {
            self.failures.retain(|t| t.elapsed().as_secs() < 60);
            if self.failures.len() >= 8 {
                return Err("rate limit".into());
            }
            if !matches!(login.as_str(), "admin" | "viewer") || password.len() > 128 {
                return Err("credentials".into());
            }
            let hash: String =
                self.db
                    .query_row("SELECT hash FROM users WHERE login=?", [&login], |r| {
                        r.get(0)
                    })?;
            if Argon2::default()
                .verify_password(
                    password.as_bytes(),
                    &PasswordHash::new(&hash).map_err(|_| "hash")?,
                )
                .is_err()
            {
                self.failures.push(Instant::now());
                log(&self.db, &login, "denied", "")?;
                return Err("credentials".into());
            }
            log(&self.db, &login, "login", "")?;
            if self.sessions.len() >= 64 {
                return Err("sessions".into());
            }
            let id = token();
            let eligible = self.status()?["pending"]["id"].as_str().map(str::to_owned);
            self.sessions.remove(&session);
            self.sessions
                .insert(id.clone(), (login, Instant::now(), eligible));
            return Ok(json!({"cookie":id}));
        }
        let Some((actor, _, eligible)) = self.sessions.get(&session).cloned() else {
            return Ok(json!({"error":"login"}));
        };
        if matches!(action, Action::Logout) {
            self.sessions.remove(&session);
            log(&self.db, &actor, "logout", "")?;
            return Ok(json!({"cookie":""}));
        }
        if actor != "admin" && !matches!(action, Action::Status) {
            log(&self.db, &actor, "forbidden", "")?;
            return Err("forbidden".into());
        }
        let mut s = self.status()?;
        match action {
            Action::Status => {
                s["user"] = json!(actor);
                s["can_confirm"] = json!(
                    eligible.is_some()
                        && eligible.as_deref() == s["pending"]["id"].as_str()
                        && actor == "admin"
                );
                let mut q=self.db.prepare("SELECT datetime(at,'unixepoch'),actor,action FROM audit ORDER BY seq DESC LIMIT 10")?;
                s["audit"] = json!(
                    q.query_map([], |r| Ok([r.get::<_, String>(0)?, r.get(1)?, r.get(2)?]))?
                        .collect::<rusqlite::Result<Vec<_>>>()?
                );
                Ok(s)
            }
            Action::Apply { base, name } => {
                if !agent::valid(&name)
                    || s["good"]["seq"] != base
                    || !s["pending"].is_null()
                    || s["drift"] != false
                    || s["observed"] == name
                {
                    return Err("conflict".into());
                }
                let id = token();
                let owner = format!("{:x}", Sha256::digest(session.as_bytes()));
                let tx = self.db.transaction()?;
                tx.execute(
                    "INSERT INTO plans VALUES(?,?,?,?,'pending')",
                    params![id, base, name, owner],
                )?;
                log(&tx, &actor, "apply", &id)?;
                tx.commit()?;
                rpc(
                    "agent",
                    json!({"op":"Apply","base":base,"name":name,"id":id}),
                )
            }
            Action::Confirm { ref id } | Action::Abort { ref id } => {
                if s["pending"]["id"] != *id {
                    return Err("stale".into());
                }
                let op = if matches!(action, Action::Confirm { .. }) {
                    let owner: String = self.db.query_row(
                        "SELECT owner FROM plans WHERE id=? AND state='pending'",
                        [id],
                        |r| r.get(0),
                    )?;
                    if eligible.as_ref() != Some(id)
                        || owner == format!("{:x}", Sha256::digest(session.as_bytes()))
                    {
                        return Err("fresh login required".into());
                    }
                    "Confirm"
                } else {
                    "Abort"
                };
                log(&self.db, &actor, op, id)?;
                let reply = rpc("agent", json!({"op":op,"id":id}))?;
                self.status()?;
                Ok(reply)
            }
            Action::Backup { pass } => {
                let data = archive(&pass, Some(s["good"]["name"].as_str().ok_or("name")?), "")?;
                log(&self.db, &actor, "backup", "")?;
                Ok(json!({"data":data}))
            }
            Action::Restore { pass, data } => {
                let name = archive(&pass, None, &data);
                log(
                    &self.db,
                    &actor,
                    if name.is_ok() {
                        "restore-preview"
                    } else {
                        "invalid-archive"
                    },
                    "",
                )?;
                Ok(json!({"name":name?}))
            }
            _ => Err("request".into()),
        }
    }
}
pub fn run() -> Result<()> {
    let _lock = lock()?;
    let mut e = Engine {
        db: db()?,
        sessions: HashMap::new(),
        failures: vec![],
    };
    verify_log(&e.db)?;
    let l = bind("engine/rpc", "web")?;
    for s in l.incoming() {
        serve(s?, "web", |v| e.request(v))
    }
    Ok(())
}
#[test]
fn encrypted_backup() {
    let pass = "test archive passphrase";
    let mut data = archive(pass, Some("router-2"), "").unwrap();
    assert_eq!(archive(pass, None, &data).unwrap(), "router-2");
    assert!(archive("different passphrase", None, &data).is_err());
    data.replace_range(0..1, if data.starts_with('0') { "1" } else { "0" });
    assert!(archive(pass, None, &data).is_err());
}

#[test]
fn audit_detects_edit() -> Result<()> {
    let db = Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE audit(seq INTEGER PRIMARY KEY,at INTEGER,actor TEXT,action TEXT,tx TEXT,digest TEXT)")?;
    log(&db, "admin", "login", "")?;
    log(&db, "admin", "apply", "plan")?;
    verify_log(&db)?;
    db.execute("UPDATE audit SET actor='viewer' WHERE seq=1", [])?;
    assert!(verify_log(&db).is_err());
    Ok(())
}
