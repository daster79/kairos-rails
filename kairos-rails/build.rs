use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        // Reserve room for CLI startup on the Windows main thread.
        println!("cargo:rustc-link-arg-bin=kairos-rails=/STACK:8388608");
    }
}
