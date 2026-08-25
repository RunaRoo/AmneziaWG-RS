pub mod common;

// Only compile Python/C# when the feature is enabled
#[cfg(feature = "python")]
pub mod pylib;

#[cfg(any(feature = "c-api", feature = "csharp"))]
pub mod cslib;