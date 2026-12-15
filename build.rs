// Build script: gives the Windows .exe its icon and version details, so it
// looks like a real app in Explorer, the taskbar, and Add/Remove Programs.
//
// The icon is drawn by src/icon_art.rs, which is shared with the app itself -
// there is no image file to keep in sync.

#[allow(dead_code)]
mod icon_art {
    include!("src/icon_art.rs");
}

fn main() {
    println!("cargo:rerun-if-changed=src/icon_art.rs");
    println!("cargo:rerun-if-changed=build.rs");

    // CARGO_CFG_TARGET_OS is the target, not the machine doing the build
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    windows_resources();
}

#[cfg(windows)]
fn windows_resources() {
    let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let icon_path = out_dir.join("petri.ico");
    std::fs::write(&icon_path,icon_art::encode_ico(&[16,24,32,48,64,128,256]))
        .expect("write petri.ico");

    let mut resource = winresource::WindowsResource::new();
    resource
        .set_icon(icon_path.to_str().expect("utf-8 OUT_DIR"))
        .set("ProductName","Petri")
        .set("FileDescription","Petri - sandbox manager and download inspector")
        .set("CompanyName","PyMite6941")
        .set("LegalCopyright","Copyright (c) 2026 PyMite6941. Source-available; redistribution prohibited.");

    // a missing resource compiler should not stop the build - the app works
    // without an embedded icon, it just looks generic in Explorer
    if let Err(error) = resource.compile() {
        println!("cargo:warning=could not embed the Windows icon: {error}");
    }
}

// cross-compiling to Windows from elsewhere: winresource is a Windows-only
// build dependency, so skip the icon rather than fail
#[cfg(not(windows))]
fn windows_resources() {
    println!("cargo:warning=building for Windows from a non-Windows host: no embedded icon");
}
