use lsg_core::PRODUCT_NAME;

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("version") | Some("--version") => {
            println!("{PRODUCT_NAME} {}", env!("CARGO_PKG_VERSION"))
        }
        _ => {
            eprintln!(
                "Поддерживается только команда `lsgctl version`; административные операции не реализованы."
            );
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_name_is_not_empty() {
        assert!(!PRODUCT_NAME.is_empty());
    }
}
