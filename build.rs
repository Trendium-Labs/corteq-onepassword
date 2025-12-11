//! Build script for corteq-onepassword.
//!
//! This script handles downloading and extracting the 1Password SDK native library
//! from PyPI at build time.

use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// 1Password SDK version to download.
const SDK_VERSION: &str = "0.3.2";

/// Platform-specific configuration for library download.
struct PlatformConfig {
    /// The wheel filename on PyPI.
    wheel_name: &'static str,
    /// SHA256 checksum of the wheel file.
    wheel_sha256: &'static str,
    /// Output library filename.
    lib_name: &'static str,
}

/// Get platform configuration for the target.
fn get_platform_config(target_os: &str, target_arch: &str) -> Option<PlatformConfig> {
    match (target_os, target_arch) {
        ("linux", "x86_64") => Some(PlatformConfig {
            wheel_name: "onepassword_sdk-0.3.2-cp311-cp311-manylinux_2_32_x86_64.whl",
            wheel_sha256: "PLACEHOLDER_LINUX_X86_64_SHA256",
            lib_name: "libop_uniffi_core.so",
        }),
        ("linux", "aarch64") => Some(PlatformConfig {
            wheel_name: "onepassword_sdk-0.3.2-cp311-cp311-manylinux_2_32_aarch64.whl",
            wheel_sha256: "5d51a73cc3ce1e1a47c95ae7f70223932babbc8cfe503371cbc1363e8a1cc732",
            lib_name: "libop_uniffi_core.so",
        }),
        ("macos", "x86_64") => Some(PlatformConfig {
            wheel_name: "onepassword_sdk-0.3.2-cp311-cp311-macosx_10_12_x86_64.whl",
            wheel_sha256: "PLACEHOLDER_MACOS_X86_64_SHA256",
            lib_name: "libop_uniffi_core.dylib",
        }),
        ("macos", "aarch64") => Some(PlatformConfig {
            wheel_name: "onepassword_sdk-0.3.2-cp311-cp311-macosx_11_0_arm64.whl",
            wheel_sha256: "PLACEHOLDER_MACOS_AARCH64_SHA256",
            lib_name: "libop_uniffi_core.dylib",
        }),
        _ => None,
    }
}

fn main() {
    // Emit rerun directives
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=ONEPASSWORD_LIB_PATH");
    println!("cargo:rerun-if-env-changed=ONEPASSWORD_SKIP_DOWNLOAD");

    // Get target platform info
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_else(|_| "unknown".to_string());
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_else(|_| "unknown".to_string());

    println!("cargo:warning=Building for {target_os}-{target_arch}");

    // Check for custom library path override
    if let Ok(custom_path) = env::var("ONEPASSWORD_LIB_PATH") {
        let path = PathBuf::from(&custom_path);
        if path.exists() {
            let path_display = path.display();
            println!("cargo:warning=Using custom library path: {path_display}");
            if let Some(parent) = path.parent() {
                let parent_display = parent.display();
                println!("cargo:rustc-link-search=native={parent_display}");
            }
            return;
        } else {
            panic!("ONEPASSWORD_LIB_PATH points to non-existent file: {custom_path}");
        }
    }

    // Check if download should be skipped (for offline builds with pre-cached library)
    if env::var("ONEPASSWORD_SKIP_DOWNLOAD").is_ok() {
        println!("cargo:warning=Skipping library download (ONEPASSWORD_SKIP_DOWNLOAD set)");
        return;
    }

    // Get platform configuration
    let config = get_platform_config(&target_os, &target_arch).unwrap_or_else(|| {
        panic!(
            "Unsupported platform: {target_os}-{target_arch}. \
             Supported platforms: linux-x86_64, linux-aarch64, macos-x86_64, macos-aarch64"
        );
    });

    // Determine output directory
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let lib_dir = out_dir.join("lib");
    fs::create_dir_all(&lib_dir).expect("Failed to create lib directory");

    let lib_path = lib_dir.join(config.lib_name);

    // Check if library already exists
    if lib_path.exists() {
        let lib_path_display = lib_path.display();
        let lib_dir_display = lib_dir.display();
        println!("cargo:warning=Library already exists: {lib_path_display}");
        println!("cargo:rustc-link-search=native={lib_dir_display}");
        return;
    }

    // Download and extract the library
    println!("cargo:warning=Downloading 1Password SDK library...");

    match download_and_extract(&config, &lib_dir) {
        Ok(_) => {
            let lib_path_display = lib_path.display();
            let lib_dir_display = lib_dir.display();
            println!("cargo:warning=Library extracted to: {lib_path_display}");
            println!("cargo:rustc-link-search=native={lib_dir_display}");
        }
        Err(e) => {
            // For now, create a stub file so compilation can continue
            // This allows the crate to compile even without the actual library
            // (useful for documentation builds, etc.)
            println!("cargo:warning=Failed to download library: {e}");
            println!("cargo:warning=Creating stub library for compilation...");

            // Create empty stub file
            fs::write(&lib_path, b"STUB").expect("Failed to create stub file");
            let lib_dir_display = lib_dir.display();
            println!("cargo:rustc-link-search=native={lib_dir_display}");
        }
    }
}

/// Download the wheel from PyPI and extract the native library.
fn download_and_extract(config: &PlatformConfig, lib_dir: &Path) -> Result<(), String> {
    let wheel_url = get_wheel_url(config)?;
    println!("cargo:warning=Downloading from: {wheel_url}");

    // Download the wheel
    let wheel_data = download_file(&wheel_url)?;

    // Verify SHA256 checksum (skip if placeholder)
    if !config.wheel_sha256.starts_with("PLACEHOLDER") {
        verify_checksum(&wheel_data, config.wheel_sha256)?;
    } else {
        println!("cargo:warning=Skipping checksum verification (placeholder checksum)");
        // Calculate and print the actual checksum for future reference
        let actual = calculate_sha256(&wheel_data);
        println!("cargo:warning=Actual SHA256: {actual}");
    }

    // Extract the library from the wheel (which is a ZIP file)
    extract_library_from_wheel(&wheel_data, lib_dir, config.lib_name)?;

    Ok(())
}

/// Get the wheel URL from PyPI JSON API.
fn get_wheel_url(config: &PlatformConfig) -> Result<String, String> {
    let api_url = format!("https://pypi.org/pypi/onepassword-sdk/{SDK_VERSION}/json");

    let response = reqwest::blocking::get(&api_url)
        .map_err(|e| format!("Failed to fetch PyPI metadata: {e}"))?;

    if !response.status().is_success() {
        let status = response.status();
        return Err(format!("PyPI API returned status: {status}"));
    }

    let json: serde_json::Value = response
        .json()
        .map_err(|e| format!("Failed to parse PyPI response: {e}"))?;

    // Find the URL for our wheel
    let urls = json["urls"]
        .as_array()
        .ok_or("No urls in PyPI response")?;

    for url_info in urls {
        let filename = url_info["filename"].as_str().unwrap_or("");
        if filename == config.wheel_name {
            return url_info["url"]
                .as_str()
                .map(|s| s.to_string())
                .ok_or_else(|| "No url field in wheel info".to_string());
        }
    }

    // If exact match not found, try to find a compatible wheel
    // (e.g., cp311 wheel might work for cp312)
    for url_info in urls {
        let filename = url_info["filename"].as_str().unwrap_or("");
        if filename.contains(&platform_tag_fragment(config)) {
            println!("cargo:warning=Using compatible wheel: {filename}");
            return url_info["url"]
                .as_str()
                .map(|s| s.to_string())
                .ok_or_else(|| "No url field in wheel info".to_string());
        }
    }

    let wheel_name = config.wheel_name;
    Err(format!(
        "Could not find wheel {wheel_name} for SDK version {SDK_VERSION}"
    ))
}

/// Get the platform-specific part of the wheel name.
fn platform_tag_fragment(config: &PlatformConfig) -> String {
    // Extract the platform tag from the wheel name
    // e.g., "manylinux_2_32_x86_64" from the wheel name
    if config.wheel_name.contains("manylinux") {
        if config.wheel_name.contains("x86_64") {
            return "manylinux_2_32_x86_64".to_string();
        } else if config.wheel_name.contains("aarch64") {
            return "manylinux_2_32_aarch64".to_string();
        }
    } else if config.wheel_name.contains("macosx") {
        if config.wheel_name.contains("arm64") {
            return "macosx_11_0_arm64".to_string();
        } else if config.wheel_name.contains("x86_64") {
            return "macosx_10_12_x86_64".to_string();
        }
    }
    config.wheel_name.to_string()
}

/// Download a file from a URL.
fn download_file(url: &str) -> Result<Vec<u8>, String> {
    let response = reqwest::blocking::get(url)
        .map_err(|e| format!("Download failed: {e}"))?;

    if !response.status().is_success() {
        let status = response.status();
        return Err(format!("Download returned status: {status}"));
    }

    response
        .bytes()
        .map(|b| b.to_vec())
        .map_err(|e| format!("Failed to read response: {e}"))
}

/// Calculate SHA256 checksum of data.
fn calculate_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Verify SHA256 checksum.
fn verify_checksum(data: &[u8], expected: &str) -> Result<(), String> {
    let actual = calculate_sha256(data);

    if actual != expected.to_lowercase() {
        return Err(format!(
            "SHA256 checksum mismatch!\nExpected: {expected}\nActual:   {actual}\n\
             The downloaded file may be corrupted or tampered with."
        ));
    }

    println!("cargo:warning=SHA256 checksum verified");
    Ok(())
}

/// Extract the native library from a wheel (ZIP) file.
fn extract_library_from_wheel(
    wheel_data: &[u8],
    output_dir: &Path,
    lib_name: &str,
) -> Result<(), String> {
    use std::io::Cursor;
    use zip::ZipArchive;

    let reader = Cursor::new(wheel_data);
    let mut archive =
        ZipArchive::new(reader).map_err(|e| format!("Failed to open wheel as ZIP: {e}"))?;

    // Collect all files for debugging
    let mut all_files = Vec::new();

    // Find and extract the library by searching for the filename
    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| format!("Failed to read ZIP entry: {e}"))?;

        let name = file.name().to_string();
        all_files.push(name.clone());

        // Check if this file ends with our library name
        if name.ends_with(lib_name) {
            let output_path = output_dir.join(lib_name);

            let mut output_file = fs::File::create(&output_path)
                .map_err(|e| format!("Failed to create output file: {e}"))?;

            std::io::copy(&mut file, &mut output_file)
                .map_err(|e| format!("Failed to write library: {e}"))?;

            // Make the library executable on Unix
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = fs::metadata(&output_path)
                    .map_err(|e| format!("Failed to get file permissions: {e}"))?
                    .permissions();
                perms.set_mode(0o755);
                fs::set_permissions(&output_path, perms)
                    .map_err(|e| format!("Failed to set permissions: {e}"))?;
            }

            let output_display = output_path.display();
            println!("cargo:warning=Extracted library from {name} to {output_display}");
            return Ok(());
        }
    }

    let files_list = all_files.join("\n");
    Err(format!(
        "Library '{lib_name}' not found in wheel. Available files:\n{files_list}"
    ))
}
