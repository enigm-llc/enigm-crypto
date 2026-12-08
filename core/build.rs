//! Builds the FrodoKEM reference implementation kept in `vendor/frodokem`.

fn main() {
    // The reference code is only needed where keys are established.
    if std::env::var_os("CARGO_FEATURE_FRODO").is_none() {
        return;
    }
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "_AMD64_",
        Ok("x86") => "_X86_",
        // The generic 32-bit configuration also serves WebAssembly.
        Ok("aarch64") | Ok("arm") | Ok("wasm32") => "_ARM_",
        other => panic!("FrodoKEM is not configured for target architecture {other:?}"),
    };
    let root = "vendor/frodokem";
    let mut build = cc::Build::new();
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("wasm32") {
        // There is no C library for this target: a few declarations stand in for it.
        build.include("wasm-include").flag("-ffreestanding");
    }
    build
        .file(format!("{root}/FrodoKEM/src/frodo1344.c"))
        .file(format!("{root}/FrodoKEM/src/util.c"))
        .file(format!("{root}/common/sha3/fips202.c"))
        .define(arch, None)
        .define("NIX", None)
        .define("_FAST_GENERIC_", None)
        .define("_AES128_FOR_A_", None)
        // The reference code calls these by names other libraries also use. They are
        // given names of our own, so that linking next to such a library cannot mix them.
        .define("randombytes", "ecpqai_frodo_randombytes")
        .define("AES128_load_schedule", "ecpqai_frodo_aes128_load_schedule")
        .define("AES128_ECB_enc_sch", "ecpqai_frodo_aes128_ecb_enc_sch")
        .define("AES128_free_schedule", "ecpqai_frodo_aes128_free_schedule")
        .opt_level(3)
        .warnings(false)
        .compile("frodokem1344");
    println!("cargo:rerun-if-changed={root}");
}
