//! 仓库/符号服务器 URL 的轻量规范化辅助，保留现有 percent-encoding 规则。

pub(crate) fn is_http_url(value: &str) -> bool {
    crate::http_client::parse_http_url(value).is_some()
}

pub(crate) fn http_base(value: &str) -> Option<&str> {
    let trimmed = value.trim().trim_end_matches('/');
    crate::http_client::parse_http_url(trimmed).map(|_| trimmed)
}

pub(crate) fn join_base_resource(base: &str, encoded_resource: &str) -> String {
    let base = base.trim().trim_end_matches('/');
    let resource = encoded_resource.trim_start_matches('/');
    format!("{base}/{resource}")
}
