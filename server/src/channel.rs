// Engine-to-agent requests only. Each connection carries exactly one request.
use super::*;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;
const DOMAIN: &[u8] = b"linux-security-gateway/agent/v1\0";

pub fn provision() -> Result<()> {
    let mut secret = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *secret);
    let public = SigningKey::from_bytes(&secret).verifying_key();
    for (name, data) in [
        ("engine/signing.key", &*secret),
        ("engine/signing.pub", public.as_bytes()),
    ] {
        let mut f = fs::File::create_new(name)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::File::open("engine")?.sync_all()?;
    Ok(())
}
fn message(nonce: &[u8; 32], body: &[u8]) -> Vec<u8> {
    [DOMAIN, nonce.as_slice(), body].concat()
}
pub fn send(s: &mut UnixStream, body: &[u8]) -> Result<()> {
    let mut nonce: [u8; 32] = rand::random();
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    s.read_exact(&mut nonce)?;
    let mut key = Zeroizing::new([0u8; 32]);
    fs::File::open("engine/signing.key")?.read_exact(&mut *key)?;
    let signature = SigningKey::from_bytes(&key).sign(&message(&nonce, body));
    s.write_all(&signature.to_bytes())?;
    s.write_all(body)?;
    Ok(())
}
pub fn receive(mut s: &UnixStream) -> Result<Value> {
    let public: [u8; 32] = fs::read("agent/engine.pub")?
        .try_into()
        .map_err(|_| "invalid pinned key")?;
    let key = VerifyingKey::from_bytes(&public)?;
    let nonce: [u8; 32] = rand::random();
    s.set_read_timeout(Some(Duration::from_secs(1)))?;
    s.set_write_timeout(Some(Duration::from_secs(1)))?;
    s.write_all(&nonce)?;
    let mut signature = [0u8; 64];
    s.read_exact(&mut signature)?;
    let mut body = Vec::new();
    s.take(LIMIT + 1).read_to_end(&mut body)?;
    if body.len() as u64 > LIMIT {
        return Err("oversize".into());
    }
    key.verify_strict(&message(&nonce, &body), &Signature::from_bytes(&signature))?;
    Ok(serde_json::from_slice(&body)?)
}
#[test]
fn challenge_binds_connection_and_request() {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let key = SigningKey::from_bytes(&secret);
    let valid_nonce: [u8; 32] = rand::random();
    let mut changed_nonce = valid_nonce;
    changed_nonce[0] ^= 1;
    let sig = key.sign(&message(&valid_nonce, b"Status"));
    for (nonce, body, ok) in [
        (&valid_nonce, b"Status".as_slice(), true),
        (&changed_nonce, b"Status", false),
        (&valid_nonce, b"Apply", false),
    ] {
        assert_eq!(
            key.verifying_key()
                .verify_strict(&message(nonce, body), &sig)
                .is_ok(),
            ok
        );
    }
}
