//! MCP 工具的 headless 业务适配层：不依赖 rmcp、tokio、App 或 UI。

pub mod coder;
pub mod error;
pub mod files;
pub mod handles;
pub mod kernel;
pub mod memory;
pub mod network;
pub mod process;
pub mod security;
pub mod service;
pub mod storage;
pub mod system;
pub mod util;
pub mod window;
