fn main() {
    // The generated CLI argument parser exceeds MSVC's 1 MiB default
    // stack in unoptimized builds, even when invoked with --version.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
        && std::env::var("OPT_LEVEL").as_deref() == Ok("0")
    {
        println!("cargo:rustc-link-arg-bin=vamparser=/STACK:8388608");
    }
}
