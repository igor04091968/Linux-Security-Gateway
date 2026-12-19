use std::env;

fn main() {
    let build_id = env::var("LSG_BUILD_ID").unwrap_or_else(|_| "development".to_owned());
    println!("cargo:rustc-env=LSG_BUILD_ID={build_id}");
    println!("cargo:rerun-if-env-changed=LSG_BUILD_ID");
}
