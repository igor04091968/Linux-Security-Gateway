use std::{
    env,
    fs::OpenOptions,
    io::{BufRead, IsTerminal, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};

use lsg_core::PRODUCT_NAME;
use lsg_security::SecurityStore;

fn default_database_url() -> Result<String, String> {
    if let Ok(url) = env::var("LSG_DATABASE_URL") {
        return Ok(url);
    }
    let state = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .ok_or_else(|| "Укажите LSG_DATABASE_URL или XDG_STATE_HOME".to_owned())?;
    Ok(format!(
        "sqlite://{}",
        state.join("lsg/lsg.sqlite3").display()
    ))
}

fn read_password_stdin<R: BufRead>(reader: R) -> Result<String, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    reader.take(1025).read_to_end(&mut bytes)?;
    if bytes.len() > 1024 || bytes.is_empty() || bytes.last() != Some(&b'\n') {
        return Err(
            "stdin должен содержать один пароль длиной не более 1023 байт и перевод строки".into(),
        );
    }
    bytes.pop();
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        return Err("stdin должен содержать ровно одну строку пароля".into());
    }
    Ok(String::from_utf8(bytes)?)
}

async fn initialize_admin(
    username: String,
    password_stdin: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(
            "Создайте администратора от отдельного локального пользователя, не от root".into(),
        );
    }
    let password = if password_stdin {
        if std::io::stdin().is_terminal() {
            return Err("--password-stdin требует перенаправленный stdin".into());
        }
        read_password_stdin(std::io::stdin().lock())?
    } else {
        let password =
            rpassword::prompt_password("Новый пароль администратора (не менее 14 символов): ")?;
        let confirmation = rpassword::prompt_password("Повторите пароль: ")?;
        if password != confirmation {
            return Err("Пароли не совпадают".into());
        }
        password
    };
    let db = SecurityStore::connect(&default_database_url()?).await?;
    db.initialize_admin(&username, &password).await?;
    println!(
        "Первый SuperAdmin создан. Пароль не выводился и не сохранялся в аргументах процесса."
    );
    Ok(())
}

fn generate_test_certificate(
    cert_path: PathBuf,
    key_path: PathBuf,
    host: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if host != "localhost"
        && !host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
    {
        return Err("тестовый сертификат разрешён только для localhost или loopback IP".into());
    }
    if cert_path == key_path {
        return Err("Пути сертификата и ключа должны различаться".into());
    }
    let mut names = vec![host.to_owned()];
    for localhost in ["localhost", "127.0.0.1", "::1"] {
        if !names.iter().any(|value| value == localhost) {
            names.push(localhost.to_owned());
        }
    }
    let generated = rcgen::generate_simple_self_signed(names)?;
    let certificate = generated.cert.pem();
    let private_key = generated.key_pair.serialize_pem();
    let mut cert = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&cert_path)?;
    if let Err(error) = cert
        .write_all(certificate.as_bytes())
        .and_then(|_| cert.sync_all())
    {
        let _ = std::fs::remove_file(cert_path);
        return Err(error.into());
    }
    let mut key = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key_path)
    {
        Ok(file) => file,
        Err(error) => {
            let _ = std::fs::remove_file(cert_path);
            return Err(error.into());
        }
    };
    if let Err(error) = key
        .write_all(private_key.as_bytes())
        .and_then(|_| key.sync_all())
    {
        let _ = std::fs::remove_file(cert_path);
        let _ = std::fs::remove_file(key_path);
        return Err(error.into());
    }
    println!(
        "Созданы локальный тестовый сертификат и закрытый ключ (права ключа 0600). Не использовать вне разработки."
    );
    Ok(())
}

fn ensure_not_root() -> Result<(), &'static str> {
    if unsafe { libc::geteuid() } == 0 {
        Err("изменяющие команды lsgctl нельзя запускать от root")
    } else {
        Ok(())
    }
}

#[tokio::main]
async fn main() {
    let result = run().await;
    if let Err(error) = result {
        eprintln!("lsgctl: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [command] if command == "version" || command == "--version" => {
            println!("{PRODUCT_NAME} {}", env!("CARGO_PKG_VERSION"));
        }
        [admin, init, username] if admin == "admin" && init == "init" => {
            initialize_admin(username.clone(), false).await?
        }
        [admin, init, username, password_stdin]
            if admin == "admin" && init == "init" && password_stdin == "--password-stdin" =>
        {
            initialize_admin(username.clone(), true).await?
        }
        [
            tls,
            generate,
            cert_flag,
            cert,
            key_flag,
            key,
            host_flag,
            host,
        ] if tls == "tls"
            && generate == "generate"
            && cert_flag == "--cert"
            && key_flag == "--key"
            && host_flag == "--host" =>
        {
            ensure_not_root()?;
            generate_test_certificate(cert.into(), key.into(), host)?;
        }
        _ => {
            return Err("Использование: lsgctl version | admin init <username> [--password-stdin] | tls generate --cert <file> --key <file> --host <localhost>".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_name_is_not_empty() {
        assert!(!PRODUCT_NAME.is_empty());
    }

    #[test]
    fn password_stdin_accepts_one_bounded_line_without_echoing_values_in_errors() {
        assert_eq!(
            read_password_stdin(std::io::Cursor::new(b"synthetic-test-password-44\n")).unwrap(),
            "synthetic-test-password-44"
        );
        assert!(read_password_stdin(std::io::Cursor::new(b"first\nsecond\n")).is_err());
        assert!(read_password_stdin(std::io::Cursor::new(b"missing-newline")).is_err());
        assert!(read_password_stdin(std::io::Cursor::new(vec![b'x'; 1025])).is_err());
    }

    #[test]
    fn generated_tls_material_is_local_create_new_and_private() {
        let directory = tempfile::tempdir().unwrap();
        let cert = directory.path().join("test.crt");
        let key = directory.path().join("test.key");
        generate_test_certificate(cert.clone(), key.clone(), "localhost").unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            std::fs::read_to_string(cert)
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
        assert!(
            generate_test_certificate(
                directory.path().join("outside.crt"),
                directory.path().join("outside.key"),
                "192.0.2.10"
            )
            .is_err()
        );
    }
}
