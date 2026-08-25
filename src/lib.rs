// WireGuard-W-RS library root
pub mod core;
pub mod ffi;

// Public re-exports for library users (Python/C#)
#[allow(unused_imports)]
pub use crate::core::*;
pub use crate::core::device::TunDevice;

// Optional FFI re-exports
#[cfg(feature = "python")]
pub use ffi::pylib::*;
#[cfg(any(feature = "c-api", feature = "csharp"))]
pub use ffi::cslib::*;