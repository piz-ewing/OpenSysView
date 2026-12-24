use super::super::*;

impl App {
    pub(crate) fn start_resource_export(
        &mut self,
        ui: &mut Ui<'_>,
        bytes: Vec<u8>,
        file_name: String,
        filter_name: &str,
        extension: &str,
    ) {
        self.pending_res_export = Some(bytes);
        ui.show_file_dialog(
            "scan-res-export",
            FileDialog::save_file()
                .title(t!("export_data").to_string())
                .filter(filter_name, &[extension])
                .file_name(file_name),
        );
    }

    pub(crate) fn remove_mod_search_row(&mut self, cells: &[String]) {
        if let Some(table) = self.data.table_mut("modSearch")
            && let Some(index) = table.rows.iter().position(|row| row.as_slice() == cells)
        {
            table.rows.remove(index);
        }
    }

    pub(crate) fn ctx_scan_file(&mut self, path: &str) {
        let check = if path.trim().is_empty() || path.trim() == "-" {
            Err(crate::application::error::ValidationError::message(
                "缺少文件路径",
            ))
        } else {
            Ok(())
        };
        if !self.ui_guard("扫描文件", check) {
            return;
        }
        self.open_scan_path(PathBuf::from(path.trim()));
    }
}
