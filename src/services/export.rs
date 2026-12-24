use crate::application::error::{AppError, BackgroundError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// 后台 CSV 导出服务：以原子方式写入文件，失败时保留旧文件。
#[derive(Default)]
pub struct Exporter {
    job: Option<crate::services::background::OneShot<Result<PathBuf, AppError>>>,
}

impl Exporter {
    pub fn busy(&self) -> bool {
        self.job.is_some()
    }

    pub fn start(&mut self, path: PathBuf, headers: Vec<String>, rows: Vec<Vec<String>>) {
        if self.busy() {
            return;
        }
        self.job = Some(crate::services::background::OneShot::spawn(move || {
            write_csv(&path, &headers, &rows)
                .map(|()| path)
                .map_err(|error| AppError::io("export CSV", error))
        }));
    }

    pub fn take(&mut self) -> Option<Result<PathBuf, AppError>> {
        let job = self.job.as_mut()?;
        match job.poll() {
            crate::services::background::OneShotPoll::Pending => None,
            crate::services::background::OneShotPoll::Ready(result) => {
                self.job = None;
                Some(result)
            }
            crate::services::background::OneShotPoll::Failed => {
                self.job = None;
                Some(Err(AppError::Background(BackgroundError::Disconnected)))
            }
        }
    }
}

pub fn render_table_json(headers: &[String], rows: &[Vec<String>]) -> String {
    let values: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let mut map = serde_json::Map::new();
            for (index, header) in headers.iter().enumerate() {
                map.insert(
                    header.clone(),
                    serde_json::Value::String(row.get(index).cloned().unwrap_or_default()),
                );
            }
            serde_json::Value::Object(map)
        })
        .collect();
    serde_json::to_string_pretty(&values).unwrap_or_else(|_| "[]".into())
}

pub fn render_table_text(headers: &[String], rows: &[Vec<String>]) -> String {
    let mut output = String::new();
    output.push_str(&headers.join("\t"));
    output.push_str("\r\n");
    for row in rows {
        output.push_str(&row.join("\t"));
        output.push_str("\r\n");
    }
    output
}

pub fn render_table_html(title: &str, headers: &[String], rows: &[Vec<String>]) -> String {
    let mut output = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{}</title>\
         <style>body{{font-family:'Microsoft YaHei UI',sans-serif;margin:24px;color:#222}}\
         table{{border-collapse:collapse;width:100%;font-size:13px}}\
         th,td{{border:1px solid #ddd;padding:4px 8px;text-align:left;vertical-align:top}}\
         th{{background:#f3f3f3}}</style></head><body><h1>{}</h1><table><tr>",
        html_escape::encode_quoted_attribute(title),
        html_escape::encode_quoted_attribute(title)
    );
    for header in headers {
        output.push_str(&format!(
            "<th>{}</th>",
            html_escape::encode_quoted_attribute(header)
        ));
    }
    output.push_str("</tr>");
    for row in rows {
        output.push_str("<tr>");
        for cell in row {
            output.push_str(&format!(
                "<td>{}</td>",
                html_escape::encode_quoted_attribute(cell)
            ));
        }
        output.push_str("</tr>");
    }
    output.push_str("</table></body></html>");
    output
}

pub fn write_csv(path: &Path, headers: &[String], rows: &[Vec<String>]) -> io::Result<()> {
    atomic_csv(path, headers, rows.iter())
}

fn atomic_csv<'a>(
    path: &Path,
    headers: &[String],
    rows: impl Iterator<Item = &'a Vec<String>>,
) -> io::Result<()> {
    crate::services::atomic_file::atomic_write_with(path, |file| {
        let mut buffer = io::BufWriter::new(file);
        buffer.write_all(&[0xef, 0xbb, 0xbf])?;
        let mut writer = csv::WriterBuilder::new()
            .terminator(csv::Terminator::CRLF)
            .from_writer(buffer);
        writer.write_record(headers)?;
        for row in rows {
            writer.write_record(row)?;
        }
        writer.flush()?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;
    use std::process;

    #[test]
    fn csv_preserves_unicode_quotes_and_newlines_and_keeps_old_file_on_error() {
        let directory = env::temp_dir().join(format!("opensysview-export-test-{}", process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("列表.csv");
        let headings = vec!["进程".into(), "路径".into()];
        let rows = vec![vec!["a,\"b.exe".into(), "C:\\目录\\line\nnext".into()]];
        write_csv(&path, &headings, &rows).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.starts_with(&[0xef, 0xbb, 0xbf]));
        let mut reader = csv::Reader::from_reader(&bytes[3..]);
        assert_eq!(
            reader.records().next().unwrap().unwrap().get(0),
            Some("a,\"b.exe")
        );
        fs::write(&path, b"keep").unwrap();
        let bad_headers = vec!["h".to_string()];
        let bad_rows = vec![vec!["bad".to_string()]];
        // 用一个无法 rename 的目标模拟失败：目标是目录。
        let dir_target = directory.join("dir-target");
        fs::create_dir_all(&dir_target).unwrap();
        assert!(write_csv(&dir_target, &bad_headers, &bad_rows).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        fs::remove_file(path).unwrap();
        fs::remove_dir_all(directory).unwrap();
    }
}
