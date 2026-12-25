//! Builds the packages that the macOS and Android apps import.
//!
//! Run this program through the aliases in `.cargo/config.toml`: `cargo apple`, `cargo android`, and
//! `cargo proto`.

use std::{
    env,
    error::Error,
    ffi::{OsStr, OsString},
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
};

type Result<T, E = Box<dyn Error>> = std::result::Result<T, E>;

/// The Mac processors to support: Apple silicon and Intel.
const APPLE_TARGETS: [&str; 2] = ["aarch64-apple-darwin", "x86_64-apple-darwin"];

/// The oldest Android API level to support. Keep this value the same as `minSdk` in
/// `packages/android/build.gradle.kts`.
const ANDROID_API: u32 = 33;

/// The version of `protoc` to use. Protobuf doesn't support generated code that is newer than the
/// runtime library, so keep this value the same as in `packages/android-protocol/build.gradle.kts`,
/// where 37.1 is called 4.37.1.
const PROTOC_VERSION: &str = "37.1";

/// The version of `protoc-gen-swift` to use. Keep this value the same as in
/// `packages/apple/Package.swift`.
const SWIFT_PROTOBUF_VERSION: &str = "1.44.0";

struct AndroidTarget {
    /// The Rust target.
    rust: &'static str,
    /// The start of the name of the NDK's compiler for this target.
    clang: &'static str,
    /// The name that Android uses for the processor type.
    abi: &'static str,
}

/// The Android processors to support: phones, older 32-bit phones, and emulators on Intel
/// computers. Emulators on Apple silicon use `arm64-v8a`, like phones.
const ANDROID_TARGETS: [AndroidTarget; 3] = [
    AndroidTarget {
        rust: "aarch64-linux-android",
        clang: "aarch64-linux-android",
        abi: "arm64-v8a",
    },
    AndroidTarget {
        rust: "armv7-linux-androideabi",
        clang: "armv7a-linux-androideabi",
        abi: "armeabi-v7a",
    },
    AndroidTarget {
        rust: "x86_64-linux-android",
        clang: "x86_64-linux-android",
        abi: "x86_64",
    },
];

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["apple"] => build_apple(),
        ["android"] => build_android(),
        ["proto"] => generate_protocol(),
        _ => Err("usage: cargo apple | cargo android | cargo proto".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Builds the Swift package in `packages/apple`.
fn build_apple() -> Result<()> {
    check_rust_targets(&APPLE_TARGETS)?;
    let package = root().join("packages/apple");
    let work = target_dir().join("apple");
    remove_dir(&work)?;

    println!("Building for {}", APPLE_TARGETS.join(", "));
    run(&mut build_release(&APPLE_TARGETS))?;
    let libraries = APPLE_TARGETS.map(|target| release_dir(target).join("liborbynx_noise.a"));

    // Put the C header in a folder with the same name as its module. Xcode merges the headers of
    // every XCFramework into one folder, so a module map at the top level could clash.
    let bindings = work.join("bindings");
    generate_bindings("swift", &bindings)?;
    let headers = work.join("headers/orbynx_noiseFFI");
    fs::create_dir_all(&headers)?;
    copy(
        &bindings.join("orbynx_noiseFFI.h"),
        &headers.join("orbynx_noiseFFI.h"),
    )?;
    copy(
        &bindings.join("orbynx_noiseFFI.modulemap"),
        &headers.join("module.modulemap"),
    )?;

    let universal = work.join("liborbynx_noise.a");
    run(xcode_tool("lipo")
        .arg("-create")
        .args(&libraries)
        .arg("-output")
        .arg(&universal))?;

    let framework = package.join("OrbynxNoiseFFI.xcframework");
    remove_dir(&framework)?;
    run(xcode_tool("xcodebuild")
        .arg("-create-xcframework")
        .arg("-library")
        .arg(&universal)
        .arg("-headers")
        .arg(work.join("headers"))
        .arg("-output")
        .arg(&framework))?;

    let sources = package.join("Sources/OrbynxNoise");
    remove_dir(&sources)?;
    fs::create_dir_all(&sources)?;
    copy(
        &bindings.join("orbynx_noise.swift"),
        &sources.join("OrbynxNoise.swift"),
    )?;

    println!("Swift package: {}", package.display());
    Ok(())
}

/// Builds the Gradle module in `packages/android`.
fn build_android() -> Result<()> {
    let rust_targets = ANDROID_TARGETS.map(|target| target.rust);
    check_rust_targets(&rust_targets)?;
    let compilers = ndk_compilers()?;

    println!("Building for {}", rust_targets.join(", "));
    let mut build = build_release(&rust_targets);
    build.env("CARGO_PROFILE_RELEASE_STRIP", "symbols");
    for target in &ANDROID_TARGETS {
        let variable = target.rust.to_uppercase().replace('-', "_");
        let clang = compilers.join(format!("{}{ANDROID_API}-clang", target.clang));
        build
            .env(format!("CARGO_TARGET_{variable}_LINKER"), clang)
            // Newer Android devices use 16 KB memory pages and can't load smaller alignments.
            .env(
                format!("CARGO_TARGET_{variable}_RUSTFLAGS"),
                "-Clink-arg=-Wl,-z,max-page-size=16384",
            );
    }
    run(&mut build)?;

    let main = root().join("packages/android/src/main");
    let libraries = main.join("jniLibs");
    remove_dir(&libraries)?;
    for target in &ANDROID_TARGETS {
        let folder = libraries.join(target.abi);
        fs::create_dir_all(&folder)?;
        copy(
            &release_dir(target.rust).join("liborbynx_noise.so"),
            &folder.join("liborbynx_noise.so"),
        )?;
    }

    let sources = main.join("kotlin");
    remove_dir(&sources)?;
    generate_bindings("kotlin", &sources)?;

    println!(
        "Gradle module: {}",
        root().join("packages/android").display()
    );
    Ok(())
}

/// Generates the message types for both apps from the files in `proto`.
fn generate_protocol() -> Result<()> {
    let protoc = homebrew_tool("protobuf", "protoc", PROTOC_VERSION)?;
    let swift_generator =
        homebrew_tool("swift-protobuf", "protoc-gen-swift", SWIFT_PROTOBUF_VERSION)?;

    // Import paths start in the folder `proto`, so pass the files relative to it.
    let proto = root().join("proto");
    let mut files: Vec<_> = fs::read_dir(proto.join("orbynx/v1"))?
        .map(|entry| Ok(Path::new("orbynx/v1").join(entry?.file_name())))
        .collect::<io::Result<_>>()?;
    files.retain(|file| file.extension() == Some(OsStr::new("proto")));
    files.sort();

    let swift = root().join("packages/apple/Sources/OrbynxProtocol");
    let android = root().join("packages/android-protocol/src/main");
    let (java, kotlin) = (android.join("java"), android.join("kotlin"));
    for folder in [&swift, &java, &kotlin] {
        remove_dir(folder)?;
        fs::create_dir_all(folder)?;
    }

    run(Command::new(&protoc)
        .current_dir(&proto)
        .arg("--fatal_warnings")
        .arg("--proto_path=.")
        .arg(option("--plugin=", &swift_generator))
        .args([
            "--swift_opt=Visibility=Public",
            "--swift_opt=FileNaming=DropPath",
        ])
        .arg(option("--swift_out=", &swift))
        .arg(option("--java_out=lite:", &java))
        .arg(option("--kotlin_out=lite:", &kotlin))
        .args(files))?;

    let vectors = encode_vectors(&protoc, &proto)?;

    println!("Swift sources: {}", swift.display());
    println!("Java and Kotlin sources: {}", android.display());
    println!("Test vectors: {}", vectors.display());
    Ok(())
}

/// Encodes each message in `vectors/messages.txt` with `protoc`, so that the tests of the apps compare
/// their libraries with a third one. Returns the file that it writes.
fn encode_vectors(protoc: &Path, proto: &Path) -> Result<PathBuf> {
    let folder = root().join("vectors");
    let mut encoded = String::new();
    for line in fs::read_to_string(folder.join("messages.txt"))?.lines() {
        if line.starts_with('#') {
            continue;
        }
        let (name, message) = line
            .split_once(": ")
            .ok_or_else(|| format!("this line has no name: {line}"))?;
        let mut child = Command::new(protoc)
            .current_dir(proto)
            .args(["--proto_path=.", "--encode=orbynx.v1.PeerMessage"])
            .arg("orbynx/v1/peer_message.proto")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        // Dropping the pipe tells `protoc` that the message is complete.
        child
            .stdin
            .take()
            .ok_or("`protoc` has no input")?
            .write_all(message.as_bytes())?;
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(format!("can't encode the message `{name}`").into());
        }
        let hex: String = output.stdout.iter().map(|b| format!("{b:02x}")).collect();
        encoded += &format!("{name} {hex}\n");
    }
    let file = folder.join("messages.hex");
    fs::write(&file, encoded)?;
    Ok(file)
}

/// Finds a tool that Homebrew installed, and checks its version. A tool with the same name can come
/// first in `PATH`, such as the `protoc` of Miniconda.
fn homebrew_tool(formula: &str, name: &str, version: &str) -> Result<PathBuf> {
    let output = Command::new("brew")
        .args(["--prefix", formula])
        .output()
        .map_err(|e| format!("can't run `brew`: {e}"))?;
    let tool = Path::new(String::from_utf8(output.stdout)?.trim())
        .join("bin")
        .join(name);
    if !output.status.success() || !tool.is_file() {
        return Err(
            format!("{name} is missing. To install it, run: brew install {formula}").into(),
        );
    }

    // For example, `libprotoc 37.1` or `protoc-gen-swift 1.44.0`.
    let output = Command::new(&tool).arg("--version").output()?;
    let text = String::from_utf8(output.stdout)?;
    let found = text.split_whitespace().last().unwrap_or("unknown");
    if found == version {
        return Ok(tool);
    }
    Err(format!(
        "{name} has version {found}, but the apps use the library for {version}. Change the \
         version in xtask/src/main.rs and in the package that uses the library, and test both apps."
    )
    .into())
}

/// Returns a command-line option that ends with a path.
fn option(name: &str, path: &Path) -> OsString {
    let mut option = OsString::from(name);
    option.push(path);
    option
}

/// Returns a command that builds the library for all of the targets at the same time.
fn build_release(targets: &[&str]) -> Command {
    let mut command = cargo();
    command.args(["build", "--release", "--lib"]);
    for target in targets {
        command.args(["--target", target]);
    }
    command
}

/// Generates the bindings from a build for this computer. They're the same for every target.
fn generate_bindings(language: &str, out_dir: &Path) -> Result<()> {
    println!("Generating the {language} bindings");
    run(cargo().args(["build", "--features", "bindgen"]))?;
    let build = target_dir().join("debug");
    let library = format!(
        "{}orbynx_noise{}",
        env::consts::DLL_PREFIX,
        env::consts::DLL_SUFFIX
    );
    run(Command::new(build.join("uniffi-bindgen"))
        // The generator looks for the crate's metadata from the current directory.
        .current_dir(root())
        .arg("generate")
        .arg(build.join(library))
        .args(["--language", language, "--no-format", "--out-dir"])
        .arg(out_dir))
}

/// Checks that rustup has the standard library for each target.
fn check_rust_targets(targets: &[&str]) -> Result<()> {
    let output = Command::new("rustup")
        .args(["target", "list", "--installed"])
        .current_dir(root())
        .output()
        .map_err(|e| format!("can't run `rustup`: {e}"))?;
    let installed = String::from_utf8(output.stdout)?;
    let missing: Vec<_> = targets
        .iter()
        .copied()
        .filter(|target| !installed.lines().any(|line| line == *target))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "Rust targets are missing. To install them, run:\n\n    rustup target add {}\n",
        missing.join(" ")
    )
    .into())
}

/// Returns the folder that holds the NDK's compilers.
fn ndk_compilers() -> Result<PathBuf> {
    let prebuilt = find_ndk()?.join("toolchains/llvm/prebuilt");
    // This folder has one subfolder, which is named after the computer's operating system.
    let host = subfolders(&prebuilt)
        .into_iter()
        .next()
        .ok_or_else(|| format!("the Android NDK has no compilers in {}", prebuilt.display()))?;
    Ok(host.join("bin"))
}

/// Finds the NDK that `ANDROID_NDK_HOME` names, or the newest one in the Android SDK.
fn find_ndk() -> Result<PathBuf> {
    if let Some(ndk) = env::var_os("ANDROID_NDK_HOME") {
        return Ok(ndk.into());
    }
    let sdk = env::var_os("ANDROID_HOME")
        .map(PathBuf::from)
        .or_else(|| env::home_dir().map(|home| home.join("Library/Android/sdk")))
        .ok_or("can't find the Android SDK. Set ANDROID_HOME to its location.")?;
    subfolders(&sdk.join("ndk"))
        .into_iter()
        .max_by_key(|folder| version(folder))
        .ok_or_else(|| {
            format!(
                "can't find the Android NDK in {}. In Android Studio, go to Settings > Languages & \
                 Frameworks > Android SDK > SDK Tools, and install NDK (Side by side). If you \
                 have the NDK somewhere else, set ANDROID_NDK_HOME to its location.",
                sdk.display()
            )
            .into()
        })
}

/// Parses a folder name such as `30.0.16248370`, so that version 30 sorts after version 9.
fn version(folder: &Path) -> Vec<u32> {
    folder
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default()
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect()
}

/// Lists the visible subfolders of a folder, or nothing if the folder doesn't exist.
fn subfolders(folder: &Path) -> Vec<PathBuf> {
    fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect()
}

/// Returns a command that uses the full Xcode app, even if `xcode-select` points to the command
/// line tools, which can't create an XCFramework.
fn xcode_tool(name: &str) -> Command {
    let mut command = Command::new("xcrun");
    command.arg(name);
    if env::var_os("DEVELOPER_DIR").is_none() {
        command.env(
            "DEVELOPER_DIR",
            "/Applications/Xcode.app/Contents/Developer",
        );
    }
    command
}

fn cargo() -> Command {
    let mut command = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    command
        .current_dir(root())
        .arg("--quiet")
        .env("CARGO_TARGET_DIR", target_dir());
    command
}

fn run(command: &mut Command) -> Result<()> {
    let status = command
        .status()
        .map_err(|e| format!("can't run {:?}: {e}", command.get_program()))?;
    if status.success() {
        return Ok(());
    }
    Err(format!("this command failed: {command:?}").into())
}

fn copy(from: &Path, to: &Path) -> Result<()> {
    fs::copy(from, to).map_err(|e| format!("can't copy {}: {e}", from.display()))?;
    Ok(())
}

/// Removes a generated folder, if it exists.
fn remove_dir(folder: &Path) -> io::Result<()> {
    match fs::remove_dir_all(folder) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Returns the repository's folder.
fn root() -> &'static Path {
    let xtask = Path::new(env!("CARGO_MANIFEST_DIR"));
    xtask.parent().unwrap_or(xtask)
}

fn target_dir() -> PathBuf {
    env::var_os("CARGO_TARGET_DIR").map_or_else(|| root().join("target"), |dir| root().join(dir))
}

fn release_dir(target: &str) -> PathBuf {
    target_dir().join(target).join("release")
}
