#![no_std]

extern crate alloc;

pub mod wire;

/// Native targets supported by Keelume's release archives.
pub enum NativeTarget {
    MacArm64,
    LinuxX64,
    LinuxArm64,
    WindowsX64,
}

impl NativeTarget {
    pub const fn triple(self) -> &'static str {
        match self {
            Self::MacArm64 => "aarch64-apple-darwin",
            Self::LinuxX64 => "x86_64-unknown-linux-gnu",
            Self::LinuxArm64 => "aarch64-unknown-linux-gnu",
            Self::WindowsX64 => "x86_64-pc-windows-msvc",
        }
    }
}
