//! GitHub Release 更新检查。

const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/piz-ewing/OpenSysView/releases/latest";

#[derive(Clone, Debug)]
pub struct LatestRelease {
    pub tag: String,
    pub url: String,
    pub name: String,
    pub published_at: String,
    pub notes: String,
    pub download_url: Option<String>,
}

#[derive(Clone, Debug)]
pub enum UpdateCheckError {
    Offline,
    Failed(String),
}

impl std::fmt::Display for UpdateCheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Offline => write!(f, "no network connection"),
            Self::Failed(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for UpdateCheckError {}

fn parse_version(version: &str) -> Vec<u64> {
    version
        .trim()
        .trim_start_matches(['v', 'V'])
        .split('.')
        .map(|part| {
            let digits: String = part.chars().take_while(|ch| ch.is_ascii_digit()).collect();
            digits.parse::<u64>().unwrap_or(0)
        })
        .collect()
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    let latest_trimmed = latest.trim().trim_start_matches(['v', 'V']);
    let current_trimmed = current.trim().trim_start_matches(['v', 'V']);
    if let (Ok(latest_version), Ok(current_version)) = (
        semver::Version::parse(latest_trimmed),
        semver::Version::parse(current_trimmed),
    ) {
        return latest_version > current_version;
    }
    let latest_parts = parse_version(latest);
    let current_parts = parse_version(current);
    let len = latest_parts.len().max(current_parts.len());
    for index in 0..len {
        let latest_part = latest_parts.get(index).copied().unwrap_or(0);
        let current_part = current_parts.get(index).copied().unwrap_or(0);
        if latest_part != current_part {
            return latest_part > current_part;
        }
    }
    false
}

fn classify_request_error(error: reqwest::Error) -> UpdateCheckError {
    if error.is_connect() || error.is_timeout() {
        UpdateCheckError::Offline
    } else {
        UpdateCheckError::Failed(format!("request failed: {error}"))
    }
}

pub fn check_latest_release() -> Result<LatestRelease, UpdateCheckError> {
    let client = crate::http_client::short_client().map_err(UpdateCheckError::Failed)?;
    let response = client
        .get(LATEST_RELEASE_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .map_err(classify_request_error)?
        .error_for_status()
        .map_err(|error| UpdateCheckError::Failed(format!("request failed: {error}")))?;
    let body = response
        .text()
        .map_err(|error| UpdateCheckError::Failed(format!("read response failed: {error}")))?;
    let value: serde_json::Value = serde_json::from_str(&body)
        .map_err(|error| UpdateCheckError::Failed(format!("parse release failed: {error}")))?;
    parse_latest_release(&value)
}

fn parse_latest_release(value: &serde_json::Value) -> Result<LatestRelease, UpdateCheckError> {
    let tag = value
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    if tag.is_empty() {
        return Err(UpdateCheckError::Failed(
            "release tag_name missing".to_owned(),
        ));
    }
    let url = value
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let name = value
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let published_at = value
        .get("published_at")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let notes = value
        .get("body")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let download_url = select_download_url(value.get("assets"));
    Ok(LatestRelease {
        tag,
        url,
        name,
        published_at,
        notes,
        download_url,
    })
}

fn select_download_url(assets: Option<&serde_json::Value>) -> Option<String> {
    let assets = assets?.as_array()?;
    let candidates: Vec<(&str, &str)> = assets
        .iter()
        .filter_map(|asset| {
            let name = asset.get("name").and_then(serde_json::Value::as_str)?;
            let url = asset
                .get("browser_download_url")
                .and_then(serde_json::Value::as_str)?;
            (!url.trim().is_empty()).then_some((name, url))
        })
        .collect();
    let preferred = candidates
        .iter()
        .find(|(name, _)| {
            let lower = name.to_ascii_lowercase();
            let windows =
                lower.contains("windows") || (lower.contains("win") && !lower.contains("darwin"));
            windows || lower.ends_with(".msi")
        })
        .or_else(|| {
            candidates.iter().find(|(name, _)| {
                let lower = name.to_ascii_lowercase();
                lower.ends_with(".exe") || lower.ends_with(".zip") || lower.ends_with(".7z")
            })
        });
    preferred
        .or_else(|| candidates.first())
        .map(|(_, url)| (*url).to_owned())
}

#[cfg(test)]
mod tests {
    use super::{is_newer_version, parse_latest_release};

    #[test]
    fn version_comparison_handles_prefix_and_widths() {
        assert!(is_newer_version("v1.2.0", "1.1.9"));
        assert!(!is_newer_version("v1.0", "1.0.0"));
        assert!(is_newer_version("1.0.10", "1.0.9"));
        assert!(is_newer_version("1.2.0", "1.2.0-rc.1"));
        assert!(!is_newer_version("1.2.0-rc.1", "1.2.0"));
    }

    #[test]
    fn release_metadata_and_windows_asset_are_parsed() {
        let value = serde_json::json!({
            "tag_name": "v1.4.0",
            "name": "OpenSysView 1.4",
            "html_url": "https://example.test/release",
            "published_at": "2026-12-23T10:00:00Z",
            "body": "Changes",
            "assets": [
                {"name": "OpenSysView-linux.tar.gz", "browser_download_url": "https://example.test/linux"},
                {"name": "OpenSysView-darwin-arm64.zip", "browser_download_url": "https://example.test/darwin"},
                {"name": "OpenSysView-win64.zip", "browser_download_url": "https://example.test/win64"}
            ]
        });
        let release = parse_latest_release(&value).unwrap();
        assert_eq!(release.tag, "v1.4.0");
        assert_eq!(release.name, "OpenSysView 1.4");
        assert_eq!(release.notes, "Changes");
        assert_eq!(
            release.download_url.as_deref(),
            Some("https://example.test/win64")
        );
    }
}
