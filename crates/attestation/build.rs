//! Reads pinned trusted OVMF firmware to get [DcapFirmware] from them
//! without embedding the whole firmware blob in the binary.
use std::{collections::HashSet, env, fs, path::PathBuf};

use attest_measure::{dcap::DcapFirmware, snp::SnpFirmware};

const FIRMWARE_DIR: &str = "assets/ovmf";
const GENERATED_FIRMWARE: &str = "trusted-firmware.json";
const SNP_FIRMWARE_DIR: &str = "assets/ovmf-snp";
const GENERATED_SNP_FIRMWARE: &str = "trusted-snp-firmware.json";

fn main() {
    let paths = firmware_paths(FIRMWARE_DIR);
    assert!(!paths.is_empty(), "trusted firmware directory contains no .fd files");

    let mut seen_mrtds = HashSet::new();
    let firmware = paths
        .iter()
        .map(|path| {
            let name = path
                .file_name()
                .expect("trusted firmware path must have a filename")
                .to_string_lossy();
            println!("cargo:rerun-if-changed={}", path.display());

            let blob = fs::read(path)
                .unwrap_or_else(|err| panic!("failed to read trusted firmware {name}: {err}"));
            let firmware = DcapFirmware::from_blob(&blob, false)
                .unwrap_or_else(|err| panic!("failed to parse trusted firmware {name}: {err}"));
            assert!(seen_mrtds.insert(firmware.mrtd), "duplicate trusted MRTD for {name}");
            firmware
        })
        .collect::<Vec<_>>();

    write_output(GENERATED_FIRMWARE, serde_json::to_vec(&firmware));

    // May be empty, then no portable SEV-SNP measurement matches
    let snp_firmware = firmware_paths(SNP_FIRMWARE_DIR)
        .iter()
        .map(|path| {
            SnpFirmware::from_file(path)
                .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()))
        })
        .collect::<Vec<_>>();
    write_output(GENERATED_SNP_FIRMWARE, serde_json::to_vec(&snp_firmware));
}

fn firmware_paths(dir: &str) -> Vec<PathBuf> {
    println!("cargo:rerun-if-changed={dir}");
    let mut paths = fs::read_dir(dir)
        .expect("failed to read trusted firmware directory")
        .map(|entry| entry.expect("failed to read trusted firmware directory entry").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "fd"))
        .collect::<Vec<_>>();
    paths.sort();
    paths
}

fn write_output(name: &str, json: serde_json::Result<Vec<u8>>) {
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR must be set")).join(name);
    fs::write(output, json.expect("failed to serialize firmware"))
        .expect("failed to write generated trusted firmware");
}
