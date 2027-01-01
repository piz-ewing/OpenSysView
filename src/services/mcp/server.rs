//! rmcp ServerHandler、工具执行器与内建 job 工具。

use std::collections::HashSet;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    handler::server::{router::tool::ToolRouter, tool::ToolCallContext, wrapper::Parameters},
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    },
    schemars,
    service::RequestContext,
    tool, tool_router,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::application::mcp::error::ToolError;
use crate::services::background::CancelToken;
use crate::services::mcp::McpServiceStatus;
use crate::services::mcp::audit;
use crate::services::mcp::jobs::McpJobs;

pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// 结果同时写入 text 与 structured_content，两处合计不得超过 MAX_RESPONSE_BYTES。
const RESULT_TEXT_LIMIT: usize = MAX_RESPONSE_BYTES / 2;
pub const SYNC_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_CONCURRENCY: usize = 8;

pub struct McpInner {
    pub status: Arc<RwLock<McpServiceStatus>>,
    pub token: Arc<RwLock<String>>,
    pub disabled_tools: Arc<RwLock<HashSet<String>>>,
    pub allow_dangerous_writes: Arc<AtomicBool>,
    pub jobs: Arc<McpJobs>,
    pub semaphore: Arc<Semaphore>,
}

impl McpInner {
    pub fn new(
        status: Arc<RwLock<McpServiceStatus>>,
        token: Arc<RwLock<String>>,
        disabled_tools: Arc<RwLock<HashSet<String>>>,
        allow_dangerous_writes: Arc<AtomicBool>,
    ) -> Self {
        Self {
            status,
            token,
            disabled_tools,
            allow_dangerous_writes,
            jobs: Arc::new(McpJobs::new()),
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENCY)),
        }
    }

    pub fn dangerous_writes_allowed(&self) -> bool {
        self.allow_dangerous_writes.load(Ordering::Acquire)
    }

    pub fn token_matches(&self, provided: &str) -> bool {
        let expected = self.token.read().unwrap_or_else(|error| error.into_inner());
        constant_time_eq(expected.as_bytes(), provided.as_bytes())
    }

    pub fn status_json(&self, tool_count: usize) -> Value {
        let status = self
            .status
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        match status {
            McpServiceStatus::Running { addr, port } => json!({
                "running": true,
                "state": "running",
                "addr": addr,
                "port": port,
                "endpoint": format!("http://{addr}:{port}/mcp"),
                "tools": tool_count,
            }),
            McpServiceStatus::Starting => json!({
                "running": false,
                "state": "starting",
                "tools": tool_count,
            }),
            McpServiceStatus::Stopped => json!({
                "running": false,
                "state": "stopped",
                "tools": tool_count,
            }),
            McpServiceStatus::Failed(message) => json!({
                "running": false,
                "state": "failed",
                "error": message,
                "tools": tool_count,
            }),
        }
    }

    pub async fn run_tool<F>(
        &self,
        tool: &'static str,
        params: Value,
        ct: CancellationToken,
        f: F,
    ) -> Result<Value, ToolError>
    where
        F: FnOnce(CancelToken) -> Result<Value, ToolError> + Send + 'static,
    {
        let started = Instant::now();
        let permit = match self.semaphore.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                let error = ToolError::busy("too many concurrent tool calls");
                audit::record(tool, Some(&params), started.elapsed(), Err(error.code));
                return Err(error);
            }
        };
        if ct.is_cancelled() {
            let error = ToolError::cancelled("request cancelled");
            audit::record(tool, Some(&params), started.elapsed(), Err(error.code));
            return Err(error);
        }
        let worker_cancel = CancelToken::new();
        let cancel_worker = worker_cancel.clone();
        let handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f(worker_cancel)
        });
        let result = tokio::select! {
            _ = ct.cancelled() => {
                cancel_worker.cancel();
                Err(ToolError::cancelled("request cancelled"))
            }
            outcome = tokio::time::timeout(SYNC_TIMEOUT, handle) => {
                match outcome {
                    Ok(Ok(value)) => value,
                    Ok(Err(error)) => Err(ToolError::internal(format!(
                        "blocking tool task failed: {error}"
                    ))),
                    Err(_) => {
                        cancel_worker.cancel();
                        Err(ToolError::timeout("tool timed out after 30 seconds"))
                    }
                }
            }
        };
        audit::record(
            tool,
            Some(&params),
            started.elapsed(),
            match &result {
                Ok(_) => Ok(()),
                Err(error) => Err(error.code),
            },
        );
        result
    }

    pub fn submit_job<F>(&self, tool: &'static str, params: Value, f: F) -> Result<Value, ToolError>
    where
        F: FnOnce(CancelToken) -> Result<Value, ToolError> + Send + 'static,
    {
        let permit = self
            .semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| ToolError::busy("too many concurrent tool calls"))?;
        let cancel = CancelToken::new();
        let slot = self.jobs.register_job(tool, cancel.clone())?;
        let job_id = slot.id.clone();
        audit::record_job_start(tool, &job_id, &params);
        let started = Instant::now();
        let worker_cancel = cancel.clone();
        let handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if worker_cancel.is_cancelled() {
                return Err(ToolError::cancelled("job cancelled before start"));
            }
            f(worker_cancel)
        });
        let jobs = self.jobs.clone();
        let slot_for_task = slot.clone();
        let job_id_for_task = job_id.clone();
        let tool_name: &'static str = tool;
        tokio::spawn(async move {
            let result = match handle.await {
                Ok(result) => result,
                Err(error) => Err(ToolError::internal(format!("job worker failed: {error}"))),
            };
            audit::record_job_finish(
                tool_name,
                &job_id_for_task,
                started.elapsed(),
                match &result {
                    Ok(_) => Ok(()),
                    Err(error) => Err(error.code),
                },
            );
            jobs.finish(&slot_for_task, result);
        });
        Ok(json!({
            "jobId": job_id,
            "status": "running",
            "tool": tool,
        }))
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() || left.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn response_too_large_error(bytes: usize) -> ToolError {
    ToolError::new(
        "response_too_large",
        format!("response size {bytes} exceeds limit {MAX_RESPONSE_BYTES}"),
    )
}

struct BoundedTextSink {
    bytes: Vec<u8>,
    len: usize,
    limit: usize,
    exceeded: bool,
}

impl BoundedTextSink {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            len: 0,
            limit,
            exceeded: false,
        }
    }
}

impl Write for BoundedTextSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.len.saturating_add(buf.len());
        if next > self.limit {
            self.exceeded = true;
            self.len = next;
            self.bytes.clear();
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "response exceeds size limit",
            ));
        }
        self.len = next;
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn tool_result(result: Result<Value, ToolError>) -> CallToolResult {
    match result {
        Ok(value) => {
            // 一次序列化同时完成大小检查与文本内容生成，避免先 to_string 再交给
            // CallToolResult::structured 重复序列化；超限时提前中止，不分配整段文本。
            let mut sink = BoundedTextSink::new(RESULT_TEXT_LIMIT);
            if let Err(error) = serde_json::to_writer(&mut sink, &value) {
                if sink.exceeded {
                    return CallToolResult::structured_error(
                        response_too_large_error(sink.len.saturating_mul(2)).to_json(),
                    );
                }
                return CallToolResult::structured_error(
                    ToolError::internal(format!("serialize tool result failed: {error}")).to_json(),
                );
            }
            let text = match String::from_utf8(sink.bytes) {
                Ok(text) => text,
                Err(error) => {
                    return CallToolResult::structured_error(
                        ToolError::internal(format!("serialize tool result failed: {error}"))
                            .to_json(),
                    );
                }
            };
            let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
            result.structured_content = Some(value);
            result
        }
        Err(error) => CallToolResult::structured_error(error.to_json()),
    }
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobStatusParams {
    #[serde(rename = "jobId", alias = "job_id")]
    pub job_id: String,
    #[serde(default, rename = "waitMs", alias = "wait_ms")]
    pub wait_ms: Option<u64>,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobCancelParams {
    #[serde(rename = "jobId", alias = "job_id")]
    pub job_id: String,
}

#[derive(Clone)]
pub struct McpServer {
    pub inner: Arc<McpInner>,
    pub tool_router: ToolRouter<McpServer>,
}

impl McpServer {
    pub fn new(inner: Arc<McpInner>) -> Self {
        let tool_router = Self::router_jobs()
            + Self::router_system()
            + Self::router_process()
            + Self::router_memory()
            + Self::router_files()
            + Self::router_handles()
            + Self::router_network()
            + Self::router_security()
            + Self::router_storage()
            + Self::router_kernel()
            + Self::router_window()
            + Self::router_coder();
        Self { inner, tool_router }
    }

    pub fn visible_tools(&self) -> Vec<Tool> {
        let disabled = self
            .inner
            .disabled_tools
            .read()
            .unwrap_or_else(|error| error.into_inner());
        self.tool_router
            .list_all()
            .into_iter()
            .filter(|tool| !disabled.contains(tool.name.as_ref()))
            .collect()
    }

    pub fn visible_tool_count(&self) -> usize {
        let disabled = self
            .inner
            .disabled_tools
            .read()
            .unwrap_or_else(|error| error.into_inner());
        self.tool_router
            .map
            .keys()
            .filter(|name| !disabled.contains(name.as_ref()))
            .count()
    }
}

#[tool_router(router = router_jobs, vis = "pub")]
impl McpServer {
    #[tool(
        description = "Query status of an asynchronous MCP job; optionally wait up to waitMs (max 30000)"
    )]
    async fn job_status(
        &self,
        Parameters(params): Parameters<JobStatusParams>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, ErrorData> {
        let result = self
            .inner
            .jobs
            .wait_status(&params.job_id, params.wait_ms, &ct)
            .await;
        Ok(tool_result(result))
    }

    #[tool(description = "Request cancellation of an asynchronous MCP job")]
    async fn job_cancel(
        &self,
        Parameters(params): Parameters<JobCancelParams>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(tool_result(self.inner.jobs.cancel(&params.job_id)))
    }
}

impl ServerHandler for McpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("OpenSysView local system inspection and control tools")
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(self.visible_tools()))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        let disabled = self
            .inner
            .disabled_tools
            .read()
            .unwrap_or_else(|error| error.into_inner());
        if disabled.contains(name) {
            return None;
        }
        self.tool_router.get(name).cloned()
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let name = request.name.clone();
        {
            let disabled = self
                .inner
                .disabled_tools
                .read()
                .unwrap_or_else(|error| error.into_inner());
            if disabled.contains(name.as_ref()) {
                return Ok(tool_result(Err(ToolError::new(
                    "tool_disabled",
                    format!("tool is disabled: {name}"),
                )))
                .into());
            }
        }
        if !self.tool_router.map.contains_key(name.as_ref()) {
            return Err(ErrorData::invalid_params(
                format!("tool not found: {name}"),
                Some(json!({"code": "tool_not_found", "tool": name})),
            ));
        }
        let tool_context = ToolCallContext::new(self, request, context);
        self.tool_router.call(tool_context).await
    }
}

/// 共享同一个预构建 ToolRouter 的轻量 ServerHandler 包装，避免无状态下每请求克隆路由表。
#[derive(Clone)]
pub struct SharedMcpServer {
    inner: Arc<McpServer>,
}

impl SharedMcpServer {
    pub fn new(server: McpServer) -> Self {
        Self {
            inner: Arc::new(server),
        }
    }
}

impl ServerHandler for SharedMcpServer {
    fn get_info(&self) -> ServerConfig {
        self.inner.get_info()
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        self.inner.list_tools(request, context).await
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.inner.get_tool(name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        self.inner.call_tool(request, context).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tool_result_serializes_once_and_matches_content_with_structured_value() {
        let value = json!({"ok": true, "rows": [1, 2, 3]});
        let result = tool_result(Ok(value.clone()));
        assert_eq!(result.is_error, Some(false));
        assert_eq!(result.structured_content, Some(value));
        let text = match result.content.first() {
            Some(ContentBlock::Text(text)) => text.text.clone(),
            other => panic!("expected text content, got {other:?}"),
        };
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            result.structured_content.unwrap()
        );
    }

    #[test]
    fn tool_result_rejects_oversized_value_before_full_text_allocation() {
        let value = Value::String("x".repeat(MAX_RESPONSE_BYTES + 64));
        let result = tool_result(Ok(value));
        assert_eq!(result.is_error, Some(true));
        let error = result.structured_content.expect("error payload");
        assert_eq!(error["error"]["code"], "response_too_large");
        assert_eq!(result.content.len(), 1);
    }
}
