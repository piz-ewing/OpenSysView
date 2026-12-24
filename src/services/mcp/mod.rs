//! 本地 MCP 服务：rmcp Streamable HTTP、工具注册、认证与任务表。

pub mod audit;
pub mod auth;
pub mod jobs;
pub mod server;
pub mod service;
pub mod tools;

pub use service::{McpService, McpServiceStatus, McpStartConfig};
