//! MCP 请求审计日志。按需记录工具名、原始参数与结果摘要，不做脱敏处理。

use std::time::Duration;

/// 仅在 debug 审计日志开启时序列化参数，避免每次工具调用都复制大 payload。
pub fn params<T: serde::Serialize>(params: &T) -> serde_json::Value {
    if log::log_enabled!(log::Level::Debug) || log::log_enabled!(log::Level::Warn) {
        serde_json::to_value(params).unwrap_or(serde_json::Value::Null)
    } else {
        serde_json::Value::Null
    }
}

pub fn record(
    tool: &str,
    params: Option<&serde_json::Value>,
    elapsed: Duration,
    outcome: Result<(), &str>,
) {
    let elapsed_ms = elapsed.as_millis();
    match outcome {
        Ok(()) => {
            if log::log_enabled!(log::Level::Debug) {
                let params = params.map(|value| value.to_string()).unwrap_or_default();
                log::debug!("mcp tool={tool} elapsed_ms={elapsed_ms} params={params} status=ok");
            }
        }
        Err(error) => {
            let params = params
                .filter(|value| !value.is_null())
                .map(|value| value.to_string())
                .unwrap_or_default();
            log::warn!(
                "mcp tool={tool} elapsed_ms={elapsed_ms} params={params} status=error error={error}"
            );
        }
    }
}

pub fn record_job_start(tool: &str, job_id: &str, params: &serde_json::Value) {
    log::debug!("mcp job={job_id} tool={tool} status=submitted params={params}");
}

pub fn record_job_finish(tool: &str, job_id: &str, elapsed: Duration, outcome: Result<(), &str>) {
    let elapsed_ms = elapsed.as_millis();
    match outcome {
        Ok(()) => {
            log::debug!("mcp job={job_id} tool={tool} elapsed_ms={elapsed_ms} status=completed")
        }
        Err(error) => log::warn!(
            "mcp job={job_id} tool={tool} elapsed_ms={elapsed_ms} status=error error={error}"
        ),
    }
}
