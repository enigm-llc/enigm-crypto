//! Builds the FrodoKEM reference implementation kept in `vendor/frodokem`.

fn main() {
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "_AMD64_",
        Ok("x86") => "_X86_",
        Ok("aarch64") | Ok("arm") => "_ARM_",
        other => panic!("FrodoKEM is not configured for target architecture {other:?}"),
    };
    let root = "vendor/frodokem";
    cc::Build::new()
        .file(format!("{root}/FrodoKEM/src/frodo1344.c"))
        .file(format!("{root}/FrodoKEM/src/util.c"))
        .file(format!("{root}/common/sha3/fips202.c"))
        .define(arch, None)
        .define("NIX", None)
        .define("_FAST_GENERIC_", None)
        .define("_AES128_FOR_A_", None)
        .opt_level(3)
        .warnings(false)
        .compile("frodokem1344");
    println!("cargo:rerun-if-changed={root}");
}
