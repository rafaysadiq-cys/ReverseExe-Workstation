//! ReverseX Core — High-Performance Reverse Engineering Workstation Engine
//! Engineered with native memory safety, zero-cost abstractions, and strict trait contracts.

pub mod traits;
pub mod pe;
pub mod elf;
pub mod ai;
pub mod dynamic;

pub use traits::{BinaryParser, Disassembler, BinaryFormat, Architecture, BinarySummary, SectionDescriptor, ImportDescriptor};
pub use pe::RustPeParser;
pub use elf::RustElfParser;
pub use ai::{RustAIAssistant, AIAssistantResponse, VulnerabilityReport};
pub use dynamic::{RustDynamicMonitor, DynamicReport, ProcessEvent};

pub const VERSION: &str = "0.4.0";

/// Universal format detection in Rust
pub fn detect_format(bytes: &[u8]) -> BinaryFormat {
    if bytes.starts_with(b"\x7fELF") {
        if bytes.len() > 4 && bytes[4] == 2 {
            BinaryFormat::Elf64
        } else {
            BinaryFormat::Elf32
        }
    } else if bytes.starts_with(b"MZ") {
        BinaryFormat::Pe32Plus
    } else {
        BinaryFormat::Raw
    }
}
