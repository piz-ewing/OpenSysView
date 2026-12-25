//! 内核 → 存储管理界面：文件管理、注册表管理、文件解锁与文件挂起。

use crate::app::App;
use crate::domain::drop_files::DropField;
use crate::ui::controls::menu;
use crate::ui::toast::ToastMessage;
use crate::ui::windows::{StorageInputKind, StorageInputState};
use cpui::t;
use cpui::{FileDialog, Ui};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
enum PickPathKind {
    File,
    Folder,
}

pub struct FsTreeBuild {
    pub nodes: Vec<crate::data::TreeNode>,
    pub cache: std::collections::HashMap<String, Vec<(String, String)>>,
    pub has_cache: std::collections::HashMap<String, bool>,
    pub known: Vec<String>,
}

pub struct RegTreeBuild {
    pub root: crate::data::TreeNode,
    pub cache: std::collections::HashMap<String, Vec<String>>,
    pub known: Vec<String>,
}

impl App {
    pub(crate) fn poll_storage_jobs(&mut self) {
        use crate::services::background::OneShotPoll;
        self.poll_scan_resource_preview_job();
        if let Some(poll) = crate::services::background::poll_slot(&mut self.k_fs_tree_job) {
            match poll {
                OneShotPoll::Ready(build) => self.apply_fs_tree_build(build),
                OneShotPoll::Failed => {
                    log::warn!("文件目录树后台任务失败");
                }
                OneShotPoll::Pending => {}
            }
        }
        if let Some(poll) = crate::services::background::poll_slot(&mut self.k_fs_right_job) {
            match poll {
                OneShotPoll::Ready((dir, result, invocation)) => {
                    if dir == self.k_fs_dir {
                        if let Err(error) = &result {
                            self.handle_app_error_shared(error, &invocation);
                        }
                        self.apply_fs_files_result(result);
                    }
                }
                OneShotPoll::Failed => {
                    log::warn!("文件列表后台任务失败");
                }
                OneShotPoll::Pending => {}
            }
        }
        if let Some(poll) = crate::services::background::poll_slot(&mut self.k_reg_tree_job) {
            match poll {
                OneShotPoll::Ready(build) => self.apply_reg_tree_build(build),
                OneShotPoll::Failed => {
                    log::warn!("注册表目录树后台任务失败");
                }
                OneShotPoll::Pending => {}
            }
        }
        if let Some(poll) = crate::services::background::poll_slot(&mut self.k_reg_values_job) {
            match poll {
                OneShotPoll::Ready((path, result, invocation)) => {
                    if path == self.k_reg_path {
                        if let Err(error) = &result {
                            self.handle_app_error_shared(error, &invocation);
                        }
                        self.apply_reg_values_result(result);
                    }
                }
                OneShotPoll::Failed => {
                    log::warn!("注册表值列表后台任务失败");
                }
                OneShotPoll::Pending => {}
            }
        }
        if let Some(poll) = crate::services::background::poll_slot(&mut self.k_pending_job) {
            match poll {
                OneShotPoll::Ready((Ok(rows), _)) => {
                    if let Some(def) = self.data.table_mut("filePending") {
                        def.rows = rows;
                    }
                }
                OneShotPoll::Ready((Err(error), invocation)) => {
                    self.handle_app_error_shared(&error, &invocation);
                    if let Some(def) = self.data.table_mut("filePending") {
                        def.rows.clear();
                    }
                }
                OneShotPoll::Failed => {
                    log::warn!("挂起文件操作后台任务失败");
                }
                OneShotPoll::Pending => {}
            }
        }
    }

    fn apply_fs_tree_build(&mut self, build: FsTreeBuild) {
        let mut nodes = build.nodes;
        self.decorate_fs_tree_icons(&mut nodes);
        self.k_fs_children_cache = build.cache;
        self.k_fs_has_children_cache = build.has_cache;
        self.k_fs_known = build.known;
        if let Some(def) = self.data.table_mut("fsTree") {
            def.tree_nodes = Some(nodes);
            def.rows.clear();
        }
        let mut collapsed = self
            .table_collapsed
            .get("table-fsTree")
            .cloned()
            .unwrap_or_default();
        for id in &self.k_fs_known {
            if self.k_fs_open.contains(id) {
                collapsed.remove(id);
            } else {
                collapsed.insert(id.clone());
            }
        }
        self.table_collapsed
            .insert("table-fsTree".to_owned(), collapsed);
    }

    fn apply_fs_files_result(
        &mut self,
        result: Result<Vec<Vec<String>>, crate::application::error::AppError>,
    ) {
        if !self.k_fs_listed_dir.eq_ignore_ascii_case(&self.k_fs_dir) {
            self.k_fs_listed_dir = self.k_fs_dir.clone();
            let pending = self.pending_table_select.remove("table-fsFiles");
            self.clear_table_selection("table-fsFiles");
            if let Some(key) = pending {
                self.pending_table_select
                    .insert("table-fsFiles".into(), key);
            }
        }
        match result {
            Ok(rows) => {
                let row_keys: Vec<String> = rows
                    .iter()
                    .map(|row| {
                        join_storage_path(
                            &self.k_fs_dir,
                            row.first().map(String::as_str).unwrap_or(""),
                        )
                    })
                    .collect();
                let icons = self.fs_file_row_icons(&rows, &row_keys);
                if let Some(def) = self.data.table_mut("fsFiles") {
                    def.rows = rows;
                    def.row_keys = row_keys;
                    def.row_icons = icons;
                }
            }
            Err(error) => {
                log::warn!("无法列出目录：{error}；文件列表将显示为空");
                if let Some(def) = self.data.table_mut("fsFiles") {
                    def.rows.clear();
                    def.row_keys.clear();
                    def.row_icons = serde_json::Value::Null;
                }
            }
        }
    }

    fn apply_reg_tree_build(&mut self, build: RegTreeBuild) {
        self.k_reg_children_cache = build.cache;
        self.k_reg_known = build.known;
        if let Some(def) = self.data.table_mut("regTree") {
            def.tree_nodes = Some(vec![build.root]);
            def.rows.clear();
        }
        let mut collapsed = self
            .table_collapsed
            .get("table-regTree")
            .cloned()
            .unwrap_or_default();
        for id in &self.k_reg_known {
            if self.k_reg_open.contains(id) {
                collapsed.remove(id);
            } else {
                collapsed.insert(id.clone());
            }
        }
        self.table_collapsed
            .insert("table-regTree".to_owned(), collapsed);
    }

    fn apply_reg_values_result(
        &mut self,
        result: Result<Vec<Vec<String>>, crate::application::error::AppError>,
    ) {
        match result {
            Ok(rows) => {
                let icons: serde_json::Map<String, serde_json::Value> = rows
                    .iter()
                    .enumerate()
                    .map(|(index, row)| {
                        let icon = match row.get(1).map(String::as_str).unwrap_or("") {
                            "REG_SZ" | "REG_EXPAND_SZ" | "REG_MULTI_SZ" => {
                                "../assets/icons/systools/regsz.ico"
                            }
                            _ => "../assets/icons/systools/regbin.ico",
                        };
                        (index.to_string(), serde_json::Value::String(icon.into()))
                    })
                    .collect();
                if let Some(def) = self.data.table_mut("regValues") {
                    def.row_keys = rows
                        .iter()
                        .map(|row| row.first().cloned().unwrap_or_default())
                        .collect();
                    def.rows = rows;
                    def.row_icons = serde_json::Value::Object(icons);
                }
            }
            Err(error) => {
                log::warn!("无法读取注册表项的值：{error}；值列表将显示为空");
                if let Some(def) = self.data.table_mut("regValues") {
                    def.rows.clear();
                    def.row_icons = serde_json::Value::Null;
                }
            }
        }
    }

    pub(crate) fn storage_files_pane(&mut self, ui: &mut Ui<'_>) {
        let common_paths = fs_common_paths();
        let mut navigate = false;
        let mut go_top = false;
        let mut go_up = false;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            let mut open = self.fs_path_popup_open;
            let field = crate::ui::controls::completion::completion_field(
                ui,
                "fs-path",
                &mut self.k_fs_path_text,
                &common_paths,
                &mut open,
                &t!("path_2").to_string(),
                &t!("common_paths").to_string(),
                true,
                30.0,
                false,
            );
            self.fs_path_popup_open = if field.accepted { false } else { open };
            navigate |= field.submitted || field.accepted;
            if ui
                .button(t!("locate_file").to_string())
                .small()
                .primary()
                .clicked()
            {
                navigate = true;
            }
            if ui.button(t!("top")).small().clicked() {
                go_top = true;
            }
            if ui.button(t!("up")).small().clicked() {
                go_up = true;
            }
        });
        if navigate {
            let path = self.k_fs_path_text.clone();
            self.locate_in_file_manager(&path);
        } else if go_top {
            if let Some(root) = fs_drive_root(&self.k_fs_dir) {
                self.navigate_fs_dir(&root, None);
                self.toast = Some(ToastMessage::info(t!("returned_to_top").to_string()));
            }
        } else if go_up {
            let parent = parent_storage_path(&self.k_fs_dir);
            if !parent.is_empty()
                && !fs_tree_node_key(&parent)
                    .eq_ignore_ascii_case(&fs_tree_node_key(&self.k_fs_dir))
            {
                self.navigate_fs_dir(&parent, None);
                self.toast = Some(ToastMessage::info(t!("returned_to_parent").to_string()));
            }
        }
        if let Some(paths) = ui.file_dialog_result("fs-copy-dest") {
            if let Some(destination) = paths.first().cloned() {
                if let Some(source) = self.pending_fs_copy.take() {
                    let destination = destination.to_string_lossy().into_owned();
                    let request = crate::application::storage::StorageWriteRequest::new(
                        crate::application::storage::StorageWriteAction::CopyPath {
                            source,
                            destination_dir: destination,
                        },
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "storage",
                        entry: "copy_dialog",
                    });
                    if let Some(detail) = self.execute_user(Ok(request)).completed() {
                        self.k_fs_children_cache.clear();
                        self.k_fs_has_children_cache.clear();
                        self.last_refreshed_kernel = None;
                        self.toast = Some(ToastMessage::info(format!(
                            "{}: {detail}",
                            t!("storage_copied_to")
                        )));
                    }
                }
            }
        }
        ui.row().w_fill().h_fill().gap(4).children(|ui| {
            ui.column().w(260.0).h_fill().gap(0).children(|ui| {
                self.table_pane(ui, "table-fsTree", "fsTree", false);
                self.sync_fs_tree_expansion();
                self.apply_fs_tree_selection();
            });
            ui.vertical_separator();
            ui.column().w_fill().h_fill().gap(0).children(|ui| {
                self.table_pane(ui, "table-fsFiles", "fsFiles", true);
            });
        });
    }

    pub(crate) fn storage_registry_pane(&mut self, ui: &mut Ui<'_>) {
        let common_paths = registry_common_paths();
        let mut navigate = false;
        let mut go_top = false;
        let mut go_up = false;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            let mut open = self.reg_path_popup_open;
            let field = crate::ui::controls::completion::completion_field(
                ui,
                "reg-path",
                &mut self.k_reg_path_text,
                &common_paths,
                &mut open,
                &t!("path_2").to_string(),
                &t!("common_paths").to_string(),
                true,
                30.0,
                false,
            );
            self.reg_path_popup_open = if field.accepted { false } else { open };
            navigate |= field.submitted || field.accepted;
            if ui
                .button(t!("enter").to_string())
                .small()
                .primary()
                .clicked()
            {
                navigate = true;
            }
            if ui.button(t!("top")).small().clicked() {
                go_top = true;
            }
            if ui.button(t!("up")).small().clicked() {
                go_up = true;
            }
        });
        if navigate {
            let path = self.k_reg_path_text.clone();
            self.navigate_reg_path(&path);
        } else if go_top {
            self.navigate_reg_path("/");
        } else if go_up {
            let parent = registry_parent_path(&self.k_reg_path);
            self.navigate_reg_path(&parent);
        }
        if self
            .data
            .tables
            .get("regTree")
            .is_some_and(|def| def.tree_nodes.is_none())
        {
            self.with_auto_refresh("storage_registry_lazy", |app| app.rebuild_registry_tree());
        }
        ui.row().w_fill().h_fill().gap(4).children(|ui| {
            ui.column().w(300.0).h_fill().gap(0).children(|ui| {
                self.table_pane(ui, "table-regTree", "regTree", false);
                self.sync_registry_tree_expansion();
                self.apply_reg_tree_selection();
            });
            ui.vertical_separator();
            ui.column().w_fill().h_fill().gap(0).children(|ui| {
                self.table_pane(ui, "table-regValues", "regValues", true);
            });
        });
    }

    fn clear_registry_tree_selection(&mut self) {
        self.clear_table_selection("table-regTree");
        self.clear_table_selection("table-regValues");
    }

    pub(crate) fn clear_table_selection(&mut self, host: &str) {
        self.table_selected.insert(host.to_owned(), None);
        self.table_selected_key.remove(host);
        self.table_row_selection.remove(host);
        self.table_cell_selection.remove(host);
        self.pending_table_select.remove(host);
        self.pending_table_scroll.remove(host);
    }

    pub(crate) fn sync_registry_tree_expansion(&mut self) {
        let mut to_open: Vec<&str> = Vec::new();
        let mut to_close: Vec<&str> = Vec::new();
        if let Some(collapsed) = self.table_collapsed.get("table-regTree") {
            for id in &self.k_reg_known {
                let open_now = !collapsed.contains(id);
                let was_open = self.k_reg_open.contains(id);
                if open_now != was_open {
                    if open_now {
                        to_open.push(id.as_str());
                    } else {
                        to_close.push(id.as_str());
                    }
                }
            }
        }
        let changed = !to_open.is_empty() || !to_close.is_empty();
        if changed {
            let to_open: Vec<String> = to_open.into_iter().map(str::to_owned).collect();
            let to_close: Vec<String> = to_close.into_iter().map(str::to_owned).collect();
            for id in to_open {
                self.k_reg_open.insert(id);
            }
            for id in to_close {
                self.k_reg_open.remove(&id);
            }
            self.with_auto_refresh("storage_registry_tree", |app| app.rebuild_registry_tree());
        }
    }

    pub(crate) fn storage_unlock_pane(&mut self, ui: &mut Ui<'_>) {
        let mut scan = false;
        let mut unlock_all = false;
        let previous_hover = self.file_drop_hover;
        let mut next_hover = None;
        let accent = ui.theme().accent;
        let mut row = ui.row().w_fill().gap(8).items_center();
        if previous_hover == Some(DropField::UnlockPath) {
            row = row.rounded(4.0).bg(accent.alpha(0.12));
        }
        let (_, response) = row.children_with_response(|ui| {
            ui.text(t!("path_2")).w(40.0);
            scan |= ui
                .text_input(&mut self.k_unlock_path)
                .mono()
                .w_fill()
                .submitted();
            let browse = ui.button(t!("browse").to_string()).small().response();
            let spec = menu::MenuSpec::new()
                .item(menu::MenuItemSpec::new(
                    PickPathKind::File,
                    t!("select_file_2").to_string(),
                ))
                .item(menu::MenuItemSpec::new(
                    PickPathKind::Folder,
                    t!("select_folder_2").to_string(),
                ));
            let mut pick = None;
            ui.dropdown_menu(&browse).children(|ui| {
                pick = menu::render_menu_spec(ui, &spec);
            });
            match pick {
                Some(PickPathKind::File) => {
                    ui.show_file_dialog(
                        "unlock-file",
                        FileDialog::open_file().title(t!("select_file_2").to_string()),
                    );
                }
                Some(PickPathKind::Folder) => {
                    ui.show_file_dialog(
                        "unlock-folder",
                        FileDialog::open_folder().title(t!("select_folder_2").to_string()),
                    );
                }
                None => {}
            }
            ui.vertical_separator();
            if ui.button(t!("unlock_all")).small().clicked() {
                unlock_all = true;
            }
        });
        if self.register_drop_field(ui, &response, DropField::UnlockPath, &mut next_hover) {
            scan = true;
        }
        self.file_drop_hover = next_hover;
        if let Some(paths) = ui
            .file_dialog_result("unlock-file")
            .or_else(|| ui.file_dialog_result("unlock-folder"))
        {
            if let Some(path) = paths.first() {
                self.k_unlock_path = path.to_string_lossy().into_owned();
                scan = true;
            }
        }
        if scan {
            self.refresh_storage_unlock();
        }
        if unlock_all {
            let path = self.k_unlock_path.clone();
            if path.trim().is_empty() {
                log::warn!("Path is empty");
                self.toast = Some(ToastMessage::warn(t!("path_is_empty").to_string()));
            } else {
                self.queue_file_unlock(path);
            }
        }
        self.table_pane(ui, "table-unlock", "unlock", true);
    }

    pub(crate) fn storage_pending_pane(&mut self, ui: &mut Ui<'_>) {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.spacer();
            if ui.button(t!("refresh")).small().clicked() {
                self.refresh_storage_pending();
            }
        });
        self.table_pane(ui, "table-filePending", "filePending", true);
    }

    pub(crate) fn run_storage_refresh_job(
        &mut self,
        action: crate::application::storage::StorageRefreshAction,
    ) {
        use crate::application::storage::StorageRefreshAction as Action;
        match action {
            Action::Files => self.refresh_storage_files_job(),
            Action::FilesRight => self.refresh_storage_files_right_job(),
            Action::FsTree => self.rebuild_fs_tree_job(),
            Action::Registry => self.refresh_storage_registry_job(),
            Action::RegistryValues => self.refresh_storage_registry_values_job(),
            Action::RegistryTree => self.rebuild_registry_tree_job(),
            Action::Unlock => self.refresh_storage_unlock_job(),
            Action::Pending => self.refresh_storage_pending_job(),
        }
    }

    pub(crate) fn refresh_storage_files(&mut self) {
        let request = crate::application::storage::StorageRefreshRequest::new(
            crate::application::storage::StorageRefreshAction::Files,
        );
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn refresh_storage_files_right(&mut self) {
        let request = crate::application::storage::StorageRefreshRequest::new(
            crate::application::storage::StorageRefreshAction::FilesRight,
        );
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn rebuild_fs_tree(&mut self) {
        let request = crate::application::storage::StorageRefreshRequest::new(
            crate::application::storage::StorageRefreshAction::FsTree,
        );
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn refresh_storage_registry(&mut self) {
        let request = crate::application::storage::StorageRefreshRequest::new(
            crate::application::storage::StorageRefreshAction::Registry,
        );
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn refresh_storage_registry_values(&mut self) {
        let request = crate::application::storage::StorageRefreshRequest::new(
            crate::application::storage::StorageRefreshAction::RegistryValues,
        );
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn rebuild_registry_tree(&mut self) {
        let request = crate::application::storage::StorageRefreshRequest::new(
            crate::application::storage::StorageRefreshAction::RegistryTree,
        );
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn refresh_storage_unlock(&mut self) {
        let request = crate::application::storage::StorageRefreshRequest::new(
            crate::application::storage::StorageRefreshAction::Unlock,
        );
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn refresh_storage_pending(&mut self) {
        let request = crate::application::storage::StorageRefreshRequest::new(
            crate::application::storage::StorageRefreshAction::Pending,
        );
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn refresh_storage_files_job(&mut self) {
        self.rebuild_fs_tree_job();
        self.refresh_storage_files_right_job();
        let target = self.k_fs_dir.clone();
        self.select_fs_tree_node(&target);
    }

    pub(crate) fn select_fs_tree_node(&mut self, path: &str) {
        let key = fs_tree_node_key(path);
        if key.is_empty() {
            return;
        }
        self.request_table_selection("table-fsTree", key);
    }

    pub(crate) fn refresh_storage_files_right_job(&mut self) {
        if self.k_fs_dir.trim().is_empty() {
            return;
        }
        let dir = self.k_fs_dir.clone();
        let job_dir = dir.clone();
        let invocation = self.current_invocation();
        let wake = self.background_wake();
        self.k_fs_right_job = Some(crate::services::background::OneShot::spawn_wake_optional(
            move || {
                let result = crate::windows::storage::storage::directory_entries(&job_dir)
                    .map_err(crate::application::error::AppError::from);
                (job_dir, result, invocation)
            },
            wake,
        ));
    }

    fn fs_file_row_icons(&mut self, rows: &[Vec<String>], paths: &[String]) -> serde_json::Value {
        let mut icons = serde_json::Map::new();
        let mut resolved: std::collections::HashMap<String, bool> =
            std::collections::HashMap::new();
        for (index, (row, path)) in rows.iter().zip(paths.iter()).enumerate() {
            let is_dir = row.get(1).is_some_and(|size| size.is_empty());
            let key = if is_dir {
                "fs-icon-folder".to_owned()
            } else {
                let ext = Path::new(path)
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if ext.is_empty() || matches!(ext.as_str(), "exe" | "dll" | "ico" | "lnk" | "cpl") {
                    format!("fs-icon-path-{}", path.to_ascii_lowercase())
                } else {
                    format!("fs-icon-ext-{ext}")
                }
            };
            let available = if let Some(&available) = resolved.get(&key) {
                available
            } else {
                let available = if self.icons.get(&key).is_some() {
                    true
                } else {
                    self.icons.set_external(
                        &key,
                        crate::windows::process::process_icons::icon_for_path(path),
                    )
                };
                resolved.insert(key.clone(), available);
                available
            };
            let icon = if available {
                key
            } else if is_dir {
                "../assets/icons/procs/folder.png".to_owned()
            } else {
                "../assets/icons/kernel/file.png".to_owned()
            };
            icons.insert(index.to_string(), serde_json::Value::String(icon));
        }
        serde_json::Value::Object(icons)
    }

    fn decorate_fs_tree_icons(&mut self, nodes: &mut [crate::data::TreeNode]) {
        let mut resolved: std::collections::HashMap<String, bool> =
            std::collections::HashMap::new();
        self.decorate_fs_tree_icons_inner(nodes, &mut resolved);
    }

    fn decorate_fs_tree_icons_inner(
        &mut self,
        nodes: &mut [crate::data::TreeNode],
        resolved: &mut std::collections::HashMap<String, bool>,
    ) {
        for node in nodes {
            if let Some(id) = node.id.clone()
                && !id.contains('\x01')
            {
                let is_drive = id.len() == 3
                    && id.as_bytes().get(1) == Some(&b':')
                    && (id.ends_with('\\') || id.ends_with('/'));
                let key = if is_drive {
                    let letter = id.chars().next().unwrap_or('C').to_ascii_uppercase();
                    format!("fs-icon-drive-{letter}")
                } else {
                    "fs-icon-folder".to_owned()
                };
                let available = if let Some(&available) = resolved.get(&key) {
                    available
                } else {
                    let available = if self.icons.get(&key).is_some() {
                        true
                    } else {
                        self.icons.set_external(
                            &key,
                            crate::windows::process::process_icons::icon_for_path(&id),
                        )
                    };
                    resolved.insert(key.clone(), available);
                    available
                };
                node.icon = Some(if available {
                    key
                } else {
                    "../assets/icons/procs/folder.png".to_owned()
                });
            }
            if let Some(children) = node.children.as_mut() {
                self.decorate_fs_tree_icons_inner(children, resolved);
            }
        }
    }

    pub(crate) fn rebuild_fs_tree_job(&mut self) {
        let open = self.k_fs_open.clone();
        let cache = std::mem::take(&mut self.k_fs_children_cache);
        let has_cache = std::mem::take(&mut self.k_fs_has_children_cache);
        let wake = self.background_wake();
        self.k_fs_tree_job = Some(crate::services::background::OneShot::spawn_wake_optional(
            move || {
                let mut cache = cache;
                let mut has_cache = has_cache;
                let mut known = Vec::new();
                let nodes: Vec<crate::data::TreeNode> =
                    crate::windows::storage::storage::list_drives()
                        .into_iter()
                        .filter_map(|row| {
                            let root = row.first()?.clone();
                            let modified = row.get(1).cloned().unwrap_or_else(|| "-".into());
                            let label = root.trim_end_matches('\\').to_owned();
                            Some(build_fs_node(
                                &root,
                                &label,
                                &modified,
                                &open,
                                &mut cache,
                                &mut has_cache,
                                &mut known,
                            ))
                        })
                        .collect();
                FsTreeBuild {
                    nodes,
                    cache,
                    has_cache,
                    known,
                }
            },
            wake,
        ));
    }

    pub(crate) fn sync_fs_tree_expansion(&mut self) {
        let mut to_open: Vec<&str> = Vec::new();
        let mut to_close: Vec<&str> = Vec::new();
        if let Some(collapsed) = self.table_collapsed.get("table-fsTree") {
            for id in &self.k_fs_known {
                let open_now = !collapsed.contains(id);
                let was_open = self.k_fs_open.contains(id);
                if open_now != was_open {
                    if open_now {
                        to_open.push(id.as_str());
                    } else {
                        to_close.push(id.as_str());
                    }
                }
            }
        }
        let changed = !to_open.is_empty() || !to_close.is_empty();
        if changed {
            let to_open: Vec<String> = to_open.into_iter().map(str::to_owned).collect();
            let to_close: Vec<String> = to_close.into_iter().map(str::to_owned).collect();
            for id in to_open {
                self.k_fs_open.insert(id);
            }
            for id in to_close {
                self.k_fs_open.remove(&id);
            }
            self.with_auto_refresh("storage_fs_tree", |app| app.rebuild_fs_tree());
        }
    }

    pub(crate) fn expand_fs_tree_for_path(&mut self) {
        let trimmed = self.k_fs_dir.trim().trim_end_matches('\\');
        let bytes = trimmed.as_bytes();
        if bytes.len() < 2 || bytes[1] != b':' {
            return;
        }
        let drive = (trimmed.as_bytes()[0] as char).to_ascii_uppercase();
        let drive_root = format!("{drive}:\\");
        let mut opened = Vec::new();
        self.k_fs_open.insert(drive_root.clone());
        opened.push(drive_root.clone());
        let mut current = drive_root;
        let rest = trimmed.get(2..).unwrap_or("").trim_start_matches('\\');
        for part in rest.split('\\') {
            if part.is_empty() {
                continue;
            }
            current = join_storage_path(&current, part);
            self.k_fs_open.insert(current.clone());
            opened.push(current.clone());
        }
        // Programmatic expansion must update the visible collapse state too; otherwise the
        // next `sync_fs_tree_expansion` sees collapsed nodes that are in `k_fs_open` and
        // collapses the path back before its tree rebuild lands.
        if let Some(collapsed) = self.table_collapsed.get_mut("table-fsTree") {
            for id in opened {
                collapsed.remove(&id);
            }
        }
    }

    fn expand_registry_tree_for_path(&mut self, path: &str) {
        let mut opened = vec!["/".to_owned()];
        self.k_reg_open.insert("/".to_owned());
        if path != "/" && !path.is_empty() {
            let parts: Vec<&str> = path.split('\\').filter(|part| !part.is_empty()).collect();
            let mut current = String::new();
            for (index, part) in parts.iter().enumerate() {
                if index == 0 {
                    current = (*part).to_owned();
                } else {
                    current = format!("{current}\\{part}");
                }
                self.k_reg_open.insert(current.clone());
                opened.push(current.clone());
            }
        }
        if let Some(collapsed) = self.table_collapsed.get_mut("table-regTree") {
            for id in opened {
                collapsed.remove(&id);
            }
        }
    }

    pub(crate) fn navigate_reg_path(&mut self, raw_path: &str) {
        let path = canonical_registry_path(raw_path);
        self.k_reg_path_text = path.clone();
        self.k_reg_path = path.clone();
        self.expand_registry_tree_for_path(&path);
        self.clear_registry_tree_selection();
        self.refresh_storage_registry();
        self.request_table_selection("table-regTree", path);
    }

    pub(crate) fn refresh_storage_registry_job(&mut self) {
        self.rebuild_registry_tree_job();
        self.refresh_storage_registry_values_job();
    }

    pub(crate) fn refresh_storage_registry_values_job(&mut self) {
        if self.k_reg_path == "/" || self.k_reg_path.trim().is_empty() {
            if let Some(def) = self.data.table_mut("regValues") {
                def.rows.clear();
                def.row_icons = serde_json::Value::Null;
            }
            return;
        }
        let path = self.k_reg_path.clone();
        let job_path = path.clone();
        let invocation = self.current_invocation();
        let wake = self.background_wake();
        self.k_reg_values_job = Some(crate::services::background::OneShot::spawn_wake_optional(
            move || {
                let result = crate::windows::storage::storage::list_registry_values(&job_path)
                    .map_err(crate::application::error::AppError::from);
                (job_path, result, invocation)
            },
            wake,
        ));
    }

    pub(crate) fn rebuild_registry_tree_job(&mut self) {
        let open = self.k_reg_open.clone();
        let caches = std::mem::take(&mut self.k_reg_children_cache);
        let wake = self.background_wake();
        self.k_reg_tree_job = Some(crate::services::background::OneShot::spawn_wake_optional(
            move || {
                let mut caches = caches;
                let mut known = Vec::new();
                let root = build_registry_node("/", "/", &open, &mut caches, &mut known);
                RegTreeBuild {
                    root,
                    cache: caches,
                    known,
                }
            },
            wake,
        ));
    }

    pub(crate) fn refresh_storage_unlock_job(&mut self) {
        let path = self.k_unlock_path.trim().to_owned();
        if path.is_empty() {
            if let Some(def) = self.data.table_mut("unlock") {
                def.rows.clear();
            }
            return;
        }
        self.submit_data_job(
            crate::services::background::DataJobKey::StorageUnlock,
            move || {
                crate::windows::storage::storage::file_handles(&path)
                    .map(crate::services::background::DataJobValue::StorageUnlock)
            },
            true,
        );
    }

    pub(crate) fn refresh_storage_pending_job(&mut self) {
        let invocation = self.current_invocation();
        let wake = self.background_wake();
        self.k_pending_job = Some(crate::services::background::OneShot::spawn_wake_optional(
            move || {
                let result = crate::windows::storage::storage::pending_file_operations()
                    .map_err(crate::application::error::AppError::from);
                (result, invocation)
            },
            wake,
        ));
    }
}

pub(crate) fn storage_error_toast(
    error: impl Into<crate::application::error::AppError>,
) -> ToastMessage {
    let error = error.into();
    log::error!("存储操作失败：{error}");
    crate::application::presenter::toast_message(&error)
}

impl App {
    pub(crate) fn apply_fs_tree_selection(&mut self) {
        // Programmatic navigation waits for its tree row to appear. Until then the tree still
        // carries the previous folder's selection; do not let that stale key undo navigation.
        if self.pending_table_select.contains_key("table-fsTree") {
            return;
        }
        let Some(id) = self.table_selected_key.get("table-fsTree").cloned() else {
            return;
        };
        if id.contains('\x01') || id == self.k_fs_dir {
            return;
        }
        self.k_fs_path_text = id.clone();
        self.k_fs_dir = id;
        self.with_auto_refresh("storage_fs_select", |app| app.refresh_storage_files_right());
    }

    pub(crate) fn apply_reg_tree_selection(&mut self) {
        let Some(id) = self.table_selected_key.get("table-regTree").cloned() else {
            return;
        };
        if id == "/" || id.contains('\x01') || id == self.k_reg_path {
            return;
        }
        self.k_reg_path_text = id.clone();
        self.k_reg_path = id;
        self.clear_table_selection("table-regValues");
        self.with_auto_refresh("storage_reg_select", |app| {
            app.refresh_storage_registry_values()
        });
    }

    pub(crate) fn locate_in_file_manager(&mut self, raw_path: &str) {
        let mut path = raw_path.trim().trim_matches('"').to_owned();
        if let Some(rest) = path.strip_prefix(r"\??\") {
            path = rest.to_owned();
        }
        if path.is_empty() {
            log::warn!("Cannot obtain process path");
            self.toast = Some(ToastMessage::warn(
                t!("cannot_obtain_process_path").to_string(),
            ));
            self.open_storage_tab(0);
            return;
        }
        let native = Path::new(&path);
        let is_dir = native.is_dir() || path.ends_with('\\') || path.ends_with('/');
        let (dir, file_name) = if is_dir {
            (path.clone(), None)
        } else {
            (
                parent_storage_path(&path),
                native
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned()),
            )
        };
        if dir.is_empty() {
            log::warn!("Cannot obtain process path");
            self.toast = Some(ToastMessage::warn(
                t!("cannot_obtain_process_path").to_string(),
            ));
            self.open_storage_tab(0);
            return;
        }
        self.navigate_fs_dir(&dir, file_name.as_deref());
        self.open_storage_tab(0);
        self.toast = Some(ToastMessage::info(
            t!("switched_to_file_manager").to_string(),
        ));
    }

    pub(crate) fn navigate_fs_dir(&mut self, raw_path: &str, select_file: Option<&str>) {
        let dir = fs_tree_node_key(raw_path);
        if dir.is_empty() {
            return;
        }
        self.k_fs_dir = dir;
        self.k_fs_path_text = match select_file {
            Some(name) => join_storage_path(&self.k_fs_dir, name),
            None => self.k_fs_dir.clone(),
        };
        self.expand_fs_tree_for_path();
        if let Some(name) = select_file {
            let key = join_storage_path(&self.k_fs_dir, name);
            self.request_table_selection("table-fsFiles", key);
        }
        self.refresh_storage_files();
    }

    pub(crate) fn open_storage_tab(&mut self, north: usize) {
        self.page = 1;
        self.kernel_tab = 8;
        if self.kernel_north.len() > 8 {
            self.kernel_north[8] = north;
        }
        self.last_refreshed_kernel = None;
        self.last_refreshed_page = None;
    }

    pub(crate) fn open_registry_value_editor(
        &mut self,
        ui: &mut cpui::Ui<'_>,
        key_path: String,
        name: String,
    ) {
        let request = crate::application::storage::RegistryValueReadRequest {
            key_path: key_path.clone(),
            name: name.clone(),
            origin: Some(crate::application::operation::UiOrigin {
                page: "storage",
                entry: "edit_registry_value",
            }),
        };
        let Some((kind, data)) = self.execute_user(Ok(request)).completed() else {
            log::error!("Read registry value failed");
            return;
        };
        let reg_type = crate::windows::storage::storage::REGISTRY_TYPE_OPTIONS
            .iter()
            .position(|(option_kind, _)| *option_kind == kind)
            .unwrap_or(0);
        let display_name = if name.is_empty() {
            t!("registry_default_value").to_string()
        } else {
            name.clone()
        };
        let title = format!("{} - {key_path}", t!("storage_edit_value_title"));
        self.open_page_dialog(
            ui,
            title,
            crate::ui::windows::PageDialog::StorageInput(StorageInputState {
                kind: StorageInputKind::EditRegValue,
                path: key_path,
                original: name,
                name: display_name,
                data,
                reg_type,
                error: String::new(),
            }),
        );
    }

    pub(crate) fn open_storage_input(
        &mut self,
        ui: &mut cpui::Ui<'_>,
        kind: StorageInputKind,
        path: String,
        original: String,
        name: String,
    ) {
        let title = match kind {
            StorageInputKind::NewFolder => t!("storage_new_folder_title").to_string(),
            StorageInputKind::NewRegValue => t!("storage_new_value_title").to_string(),
            StorageInputKind::RenameRegKey => t!("storage_rename_key_title").to_string(),
            StorageInputKind::RenameRegValue => t!("storage_rename_value_title").to_string(),
            StorageInputKind::RenameFile => t!("storage_rename_file_title").to_string(),
            StorageInputKind::EditRegValue => t!("storage_edit_value_title").to_string(),
        };
        let title = format!("{title} - {path}");
        self.open_page_dialog(
            ui,
            title,
            crate::ui::windows::PageDialog::StorageInput(StorageInputState {
                kind,
                path,
                original,
                name,
                data: String::new(),
                reg_type: 0,
                error: String::new(),
            }),
        );
    }
}

impl App {
    pub(crate) fn complete_storage_input(
        &mut self,
        s: &StorageInputState,
        heading: &str,
        message: String,
    ) {
        match s.kind {
            StorageInputKind::NewFolder | StorageInputKind::RenameFile => {
                self.k_fs_children_cache.clear();
                self.k_fs_has_children_cache.clear();
                self.last_refreshed_kernel = None;
            }
            StorageInputKind::NewRegValue => {
                let path = if s.reg_type == 0 {
                    self.k_reg_children_cache.clear();
                    let parent = s.path.trim().trim_end_matches('\\');
                    format!("{parent}\\{}", s.name.trim())
                } else {
                    s.path.clone()
                };
                self.navigate_reg_path(&path);
            }
            StorageInputKind::RenameRegKey => {
                self.k_reg_children_cache.clear();
                let parent = s
                    .path
                    .rsplit_once('\\')
                    .map(|(parent, _)| parent)
                    .unwrap_or(&s.path);
                let renamed = format!("{parent}\\{}", s.name.trim());
                self.navigate_reg_path(&renamed);
            }
            StorageInputKind::RenameRegValue | StorageInputKind::EditRegValue => {
                let path = s.path.clone();
                self.navigate_reg_path(&path);
            }
        }
        self.toast = Some(ToastMessage::info(format!("{heading}: {message}")));
        self.last_refreshed_kernel = None;
    }
}

pub(crate) fn join_storage_path(base: &str, name: &str) -> String {
    let base = base.trim_end_matches(['\\', '/']);
    if base.is_empty() {
        name.to_owned()
    } else {
        format!("{base}\\{name}")
    }
}

fn fs_drive_root(path: &str) -> Option<String> {
    let key = fs_tree_node_key(path);
    let bytes = key.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        Some(format!("{}:\\", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

fn fs_common_paths() -> &'static [String] {
    static PATHS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    PATHS.get_or_init(|| {
        let mut paths: Vec<String> = Vec::new();
        let mut push = |path: &Path| {
            if !path.is_dir() {
                return;
            }
            let key = fs_tree_node_key(&path.to_string_lossy());
            if !key.is_empty()
                && !paths
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(&key))
            {
                paths.push(key);
            }
        };
        let user_profile = std::env::var_os("USERPROFILE").map(PathBuf::from);
        if let Some(profile) = &user_profile {
            push(&profile.join("Music"));
            push(&profile.join("Desktop"));
        }
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| user_profile.as_ref().map(|p| p.join("AppData\\Local")));
        if let Some(local) = &local_app_data {
            push(&local.join("Temp"));
        }
        if let Some(root) = std::env::var_os("SystemRoot") {
            let root = PathBuf::from(root);
            push(&root);
            push(&root.join("System32"));
            push(&root.join("SysWOW64"));
            if let Some(value) = std::env::var_os("ProgramFiles") {
                push(Path::new(&value));
            }
            if let Some(value) = std::env::var_os("ProgramFiles(x86)") {
                push(Path::new(&value));
            }
            push(&root.join("System32").join("drivers"));
            push(&root.join("System32").join("drivers").join("etc"));
        } else {
            if let Some(value) = std::env::var_os("ProgramFiles") {
                push(Path::new(&value));
            }
            if let Some(value) = std::env::var_os("ProgramFiles(x86)") {
                push(Path::new(&value));
            }
        }
        let roaming = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| user_profile.as_ref().map(|p| p.join("AppData\\Roaming")));
        if let Some(roaming) = &roaming {
            push(roaming);
        }
        if let Some(local) = &local_app_data {
            push(local);
        }
        if let Some(roaming) = &roaming {
            push(&roaming.join("Microsoft").join("Windows").join("Start Menu"));
            push(
                &roaming
                    .join("Microsoft")
                    .join("Internet Explorer")
                    .join("Quick Launch"),
            );
        }
        paths
    })
}

pub(crate) fn fs_tree_node_key(path: &str) -> String {
    let mut key = path.trim().replace('/', "\\");
    while key.len() > 3 && key.ends_with('\\') {
        key.pop();
    }
    if key.len() == 2 && key.ends_with(':') {
        key.push('\\');
    }
    key
}

pub(crate) fn parent_storage_path(path: &str) -> String {
    Path::new(path)
        .parent()
        .map(|parent| parent.to_string_lossy().into_owned())
        .unwrap_or_default()
}

impl App {
    pub(crate) fn handle_storage_ctx(
        &mut self,
        ui: &mut cpui::Ui<'_>,
        menu_key: &str,
        label: &str,
        row_key: Option<&str>,
        cells: &[String],
    ) -> bool {
        use crate::app::PendingDialogAction;
        let cell = |index: usize| cells.get(index).map(|value| value.trim()).unwrap_or("");
        match menu_key {
            "k_fstree" => {
                let path = row_key
                    .filter(|key| !key.contains('\x01'))
                    .map(str::to_owned)
                    .unwrap_or_else(|| cell(0).to_owned());
                match label {
                    "刷新" => {
                        self.k_fs_children_cache.clear();
                        self.k_fs_has_children_cache.clear();
                        self.refresh_storage_files();
                        true
                    }
                    "打开目录" => {
                        self.navigate_fs_dir(&path, None);
                        true
                    }
                    "解锁占用" => {
                        self.k_unlock_path = path;
                        self.open_storage_tab(2);
                        true
                    }
                    "命令提示符" => {
                        if self.execute_shell(
                            crate::application::shell::ShellOpenTarget::CmdPrompt(path.clone()),
                            "storage",
                            "context_menu",
                        ) {
                            self.toast =
                                Some(ToastMessage::info(t!("command_prompt_h").to_string()));
                        }
                        true
                    }
                    "定位到资源管理器" => {
                        if self.execute_shell(
                            crate::application::shell::ShellOpenTarget::Explorer(path.clone()),
                            "storage",
                            "context_menu",
                        ) {
                            self.toast = Some(ToastMessage::info(format!(
                                "{}: {path}",
                                t!("located_in_explorer")
                            )));
                        }
                        true
                    }
                    "属性" => {
                        if self.execute_shell(
                            crate::application::shell::ShellOpenTarget::Properties(path.clone()),
                            "storage",
                            "context_menu",
                        ) {
                            self.toast = Some(ToastMessage::info(t!("properties").to_string()));
                        }
                        true
                    }
                    _ => false,
                }
            }
            "k_fsfiles" => {
                let name = cell(0).to_owned();
                let path = join_storage_path(&self.k_fs_dir, &name);
                let is_dir = Path::new(&path).is_dir();
                match label {
                    "刷新" => {
                        self.k_fs_children_cache.clear();
                        self.k_fs_has_children_cache.clear();
                        self.refresh_storage_files();
                        true
                    }
                    "新建文件夹" | "新建" => {
                        self.open_storage_input(
                            ui,
                            StorageInputKind::NewFolder,
                            self.k_fs_dir.clone(),
                            String::new(),
                            String::new(),
                        );
                        true
                    }
                    "查看文件" => {
                        if is_dir {
                            if self.execute_shell(
                                crate::application::shell::ShellOpenTarget::Folder(path.clone()),
                                "storage",
                                "context_menu",
                            ) {
                                self.toast =
                                    Some(ToastMessage::info(format!("{}: {path}", t!("open"))));
                            }
                        } else {
                            self.open_filerw_at(ui, path, 0);
                        }
                        true
                    }
                    "打开文件" => {
                        if is_dir {
                            self.navigate_fs_dir(&path, None);
                        } else if self.execute_shell(
                            crate::application::shell::ShellOpenTarget::File(path.clone()),
                            "storage",
                            "context_menu",
                        ) {
                            self.toast =
                                Some(ToastMessage::info(format!("{}: {path}", t!("open"))));
                        }
                        true
                    }
                    "扫描文件" => {
                        if is_dir {
                            log::warn!("Only a single file is supported");
                            self.toast = Some(ToastMessage::warn(
                                t!("only_a_single_dropped_file_is_supported").to_string(),
                            ));
                        } else {
                            self.open_scan_path(Path::new(&path).to_path_buf());
                        }
                        true
                    }
                    "解锁占用" => {
                        self.k_unlock_path = path;
                        self.open_storage_tab(2);
                        true
                    }
                    "常规删除" | "强制删除" => {
                        let permanent = label == "强制删除";
                        self.show_confirm_dialog(
                            ui,
                            t!("delete").to_string(),
                            t!("storage_confirm_delete", path = path.as_str()).to_string(),
                            PendingDialogAction::StorageDelete { path, permanent },
                        );
                        true
                    }
                    "设置拒绝访问" | "设置允许访问" => {
                        let deny = label == "设置拒绝访问";
                        let request = crate::application::storage::StorageWriteRequest::new(
                            crate::application::storage::StorageWriteAction::SetFileAccess {
                                path: path.clone(),
                                deny,
                            },
                        )
                        .with_origin(
                            crate::application::operation::UiOrigin {
                                page: "storage",
                                entry: "context_menu",
                            },
                        );
                        if let Some(detail) = self.execute_user(Ok(request)).completed() {
                            self.toast = Some(ToastMessage::info(format!(
                                "{}: {detail}",
                                crate::messages::tr(label)
                            )));
                        }
                        true
                    }
                    "设置RHS属性" | "移除RHS属性" => {
                        let enable = label == "设置RHS属性";
                        let request = crate::application::storage::StorageWriteRequest::new(
                            crate::application::storage::StorageWriteAction::SetRhsAttributes {
                                path: path.clone(),
                                enable,
                            },
                        )
                        .with_origin(
                            crate::application::operation::UiOrigin {
                                page: "storage",
                                entry: "context_menu",
                            },
                        );
                        if let Some(detail) = self.execute_user(Ok(request)).completed() {
                            self.toast = Some(ToastMessage::info(format!(
                                "{}: {detail}",
                                crate::messages::tr(label)
                            )));
                        }
                        true
                    }
                    "命令提示符" => {
                        let dir = if is_dir {
                            path.clone()
                        } else {
                            parent_storage_path(&path)
                        };
                        if self.execute_shell(
                            crate::application::shell::ShellOpenTarget::CmdPrompt(dir),
                            "storage",
                            "files_menu",
                        ) {
                            self.toast =
                                Some(ToastMessage::info(t!("command_prompt_h").to_string()));
                        }
                        true
                    }
                    "定位到文件管理" => {
                        self.locate_in_file_manager(&path);
                        true
                    }
                    "重命名" => {
                        self.open_storage_input(
                            ui,
                            StorageInputKind::RenameFile,
                            path,
                            name.clone(),
                            name,
                        );
                        true
                    }
                    "复制到" => {
                        self.pending_fs_copy = Some(path);
                        ui.show_file_dialog(
                            "fs-copy-dest",
                            cpui::FileDialog::open_folder()
                                .title(t!("storage_copy_to_title").to_string()),
                        );
                        true
                    }
                    "复制文件名" => {
                        ui.copy_text(name);
                        self.toast =
                            Some(ToastMessage::info(t!("copied_to_clipboard").to_string()));
                        true
                    }
                    "复制完整路径" => {
                        ui.copy_text(path);
                        self.toast =
                            Some(ToastMessage::info(t!("copied_to_clipboard").to_string()));
                        true
                    }
                    "定位到资源管理器" => {
                        let target = if is_dir {
                            crate::application::shell::ShellOpenTarget::Folder(path.clone())
                        } else {
                            crate::application::shell::ShellOpenTarget::Explorer(path.clone())
                        };
                        if self.execute_shell(target, "storage", "files_menu") {
                            self.toast = Some(ToastMessage::info(format!(
                                "{}: {path}",
                                t!("located_in_explorer")
                            )));
                        }
                        true
                    }
                    "属性" => {
                        if self.execute_shell(
                            crate::application::shell::ShellOpenTarget::Properties(path.clone()),
                            "storage",
                            "files_menu",
                        ) {
                            self.toast = Some(ToastMessage::info(t!("properties").to_string()));
                        }
                        true
                    }
                    _ => false,
                }
            }
            "k_regtree" => {
                let name = cell(0).to_owned();
                let full = row_key
                    .filter(|key| *key != "/" && !key.contains('\x01'))
                    .map(str::to_owned)
                    .unwrap_or_else(|| join_storage_path(&self.k_reg_path, &name));
                match label {
                    "刷新" => {
                        self.k_reg_children_cache.clear();
                        self.refresh_storage_registry();
                        true
                    }
                    "跳转到注册表编辑器" => {
                        if self.execute_shell(
                            crate::application::shell::ShellOpenTarget::RegistryEditor,
                            "storage",
                            "registry_menu",
                        ) {
                            self.toast =
                                Some(ToastMessage::info(t!("open_registry_editor").to_string()));
                        }
                        true
                    }
                    "常规删除" => {
                        self.show_confirm_dialog(
                            ui,
                            t!("delete").to_string(),
                            t!("storage_confirm_delete", path = full.as_str()).to_string(),
                            PendingDialogAction::StorageDeleteRegistryKey { path: full },
                        );
                        true
                    }
                    "重命名" => {
                        self.open_storage_input(
                            ui,
                            StorageInputKind::RenameRegKey,
                            full,
                            name.clone(),
                            name,
                        );
                        true
                    }
                    "复制完整路径" => {
                        ui.copy_text(full);
                        self.toast =
                            Some(ToastMessage::info(t!("copied_to_clipboard").to_string()));
                        true
                    }
                    "新建" => {
                        // 树节点右键新建默认创建注册表项，仍可在对话框中选择值类型。
                        self.open_storage_new_value(ui, full, 0);
                        true
                    }
                    _ => false,
                }
            }
            "k_regvalues" => {
                let display_name = cell(0).to_owned();
                let name = if display_name == t!("registry_default_value").to_string() {
                    String::new()
                } else {
                    display_name.clone()
                };
                let key_path = self.k_reg_path.clone();
                let full = if name.is_empty() {
                    format!("{}\\{display_name}", key_path.trim_end_matches('\\'))
                } else {
                    join_storage_path(&key_path, &name)
                };
                match label {
                    "刷新" => {
                        self.refresh_storage_registry_values();
                        true
                    }
                    "查看注册表" => {
                        self.open_registry_value_editor(ui, key_path.clone(), name.clone());
                        true
                    }
                    "跳转到注册表编辑器" => {
                        if self.execute_shell(
                            crate::application::shell::ShellOpenTarget::RegistryEditor,
                            "storage",
                            "registry_menu",
                        ) {
                            self.toast =
                                Some(ToastMessage::info(t!("open_registry_editor").to_string()));
                        }
                        true
                    }
                    "常规删除" => {
                        self.show_confirm_dialog(
                            ui,
                            t!("delete").to_string(),
                            t!("storage_confirm_delete", path = full.as_str()).to_string(),
                            PendingDialogAction::StorageDeleteRegistryValue { key_path, name },
                        );
                        true
                    }
                    "重命名" => {
                        let initial = if name.is_empty() {
                            String::new()
                        } else {
                            display_name
                        };
                        self.open_storage_input(
                            ui,
                            StorageInputKind::RenameRegValue,
                            key_path,
                            name,
                            initial,
                        );
                        true
                    }
                    "复制完整路径" => {
                        ui.copy_text(full);
                        self.toast =
                            Some(ToastMessage::info(t!("copied_to_clipboard").to_string()));
                        true
                    }
                    "新建" => {
                        self.open_storage_new_value(ui, key_path, 1);
                        true
                    }
                    _ => false,
                }
            }
            "k_unlock" => {
                let path = cell(2).to_owned();
                match label {
                    "刷新" => {
                        self.refresh_storage_unlock();
                        true
                    }
                    "全部解锁" => {
                        self.queue_file_unlock(path);
                        true
                    }
                    "扫描文件" => {
                        self.k_unlock_path = path;
                        self.refresh_storage_unlock();
                        true
                    }
                    "定位到文件管理" => {
                        self.locate_in_file_manager(&path);
                        true
                    }
                    "定位到资源管理器" => {
                        if self.execute_shell(
                            crate::application::shell::ShellOpenTarget::Explorer(path.clone()),
                            "storage",
                            "unlock_menu",
                        ) {
                            self.toast = Some(ToastMessage::info(format!(
                                "{}: {path}",
                                t!("located_in_explorer")
                            )));
                        }
                        true
                    }
                    "属性" => {
                        if self.execute_shell(
                            crate::application::shell::ShellOpenTarget::Properties(path.clone()),
                            "storage",
                            "unlock_menu",
                        ) {
                            self.toast = Some(ToastMessage::info(t!("properties").to_string()));
                        }
                        true
                    }
                    _ => false,
                }
            }
            "k_pending" => {
                let source = cell(1).to_owned();
                let target = cell(2).to_owned();
                match label {
                    "刷新" => {
                        self.refresh_storage_pending();
                        true
                    }
                    "打开源位置" => {
                        let target = if Path::new(&source).exists() {
                            crate::application::shell::ShellOpenTarget::Explorer(source.clone())
                        } else {
                            let parent = parent_storage_path(&source);
                            crate::application::shell::ShellOpenTarget::Folder(
                                if parent.is_empty() {
                                    source.clone()
                                } else {
                                    parent
                                },
                            )
                        };
                        if self.execute_shell(target, "storage", "pending_menu") {
                            self.toast = Some(ToastMessage::info(format!(
                                "{}: {source}",
                                t!("located_in_explorer")
                            )));
                        }
                        true
                    }
                    "打开目标位置" => {
                        if target.is_empty() {
                            log::warn!("Path is empty");
                            self.toast = Some(ToastMessage::warn(t!("path_is_empty").to_string()));
                        } else {
                            let target_path = if Path::new(&target).exists() {
                                crate::application::shell::ShellOpenTarget::Explorer(target.clone())
                            } else {
                                let parent = parent_storage_path(&target);
                                crate::application::shell::ShellOpenTarget::Folder(
                                    if parent.is_empty() {
                                        target.clone()
                                    } else {
                                        parent
                                    },
                                )
                            };
                            if self.execute_shell(target_path, "storage", "pending_menu") {
                                self.toast = Some(ToastMessage::info(format!(
                                    "{}: {target}",
                                    t!("located_in_explorer")
                                )));
                            }
                        }
                        true
                    }
                    "跳转到注册表" => {
                        self.navigate_reg_path(
                            "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager",
                        );
                        self.open_storage_tab(1);
                        true
                    }
                    "删除所选挂起操作" => {
                        let index = row_key
                            .and_then(|key| key.parse::<usize>().ok())
                            .filter(|index| {
                                self.data
                                    .tables
                                    .get("filePending")
                                    .is_some_and(|def| *index < def.rows.len())
                            })
                            .or_else(|| {
                                self.data.tables.get("filePending").and_then(|def| {
                                    def.rows.iter().position(|row| row.as_slice() == cells)
                                })
                            });
                        if let Some(index) = index {
                            self.show_confirm_dialog(
                                ui,
                                t!("delete").to_string(),
                                t!("storage_confirm_delete_operation").to_string(),
                                PendingDialogAction::StorageRemovePending { index: Some(index) },
                            );
                        }
                        true
                    }
                    "清空所有挂起操作" => {
                        self.show_confirm_dialog(
                            ui,
                            t!("clear").to_string(),
                            t!("storage_confirm_clear_pending").to_string(),
                            PendingDialogAction::StorageRemovePending { index: None },
                        );
                        true
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn open_storage_new_value(&mut self, ui: &mut cpui::Ui<'_>, key_path: String, reg_type: usize) {
        let title = format!("{} - {key_path}", t!("storage_new_value_title"));
        self.open_page_dialog(
            ui,
            title,
            crate::ui::windows::PageDialog::StorageInput(StorageInputState {
                kind: StorageInputKind::NewRegValue,
                path: key_path,
                original: String::new(),
                name: String::new(),
                data: String::new(),
                reg_type,
                error: String::new(),
            }),
        );
    }
}

fn registry_common_paths() -> &'static [String] {
    static PATHS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    PATHS.get_or_init(|| {
    const PATHS: [&str; 9] = [
        r"HKEY_USERS\S-1-5-18\Environment",
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\explorer\Desktop\NameSpace",
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\services",
        r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        r"HKEY_CLASSES_ROOT\CLSID",
    ];
        PATHS.iter().map(|path| (*path).to_owned()).collect()
    })
}

fn canonical_registry_path(raw_path: &str) -> String {
    const HIVES: [&str; 5] = [
        "HKEY_CLASSES_ROOT",
        "HKEY_CURRENT_CONFIG",
        "HKEY_CURRENT_USER",
        "HKEY_LOCAL_MACHINE",
        "HKEY_USERS",
    ];
    let trimmed = raw_path.trim().trim_matches('"').trim_end_matches('\\');
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_owned();
    }
    let parts: Vec<&str> = trimmed
        .split('\\')
        .filter(|part| !part.is_empty())
        .collect();
    let Some(first) = parts.first() else {
        return "/".to_owned();
    };
    let Some(hive) = HIVES.iter().find(|hive| hive.eq_ignore_ascii_case(first)) else {
        return trimmed.to_owned();
    };
    let mut path = (*hive).to_owned();
    for part in &parts[1..] {
        let actual = crate::windows::storage::storage::list_registry_subkey_names(&path)
            .inspect_err(|error| {
                log::warn!("无法枚举注册表子键：{error}");
            })
            .ok()
            .and_then(|names| {
                names
                    .into_iter()
                    .find(|name| name.eq_ignore_ascii_case(part))
            })
            .unwrap_or_else(|| (*part).to_owned());
        path = format!("{path}\\{actual}");
    }
    path
}

fn registry_parent_path(path: &str) -> String {
    let trimmed = path.trim().trim_end_matches('\\');
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_owned();
    }
    if let Some((parent, _)) = trimmed.rsplit_once('\\') {
        parent.to_owned()
    } else {
        "/".to_owned()
    }
}

fn registry_children_names(
    path: &str,
    caches: &mut std::collections::HashMap<String, Vec<String>>,
) -> Vec<String> {
    if let Some(cached) = caches.get(path) {
        return cached.clone();
    }
    let names =
        crate::windows::storage::storage::list_registry_subkey_names(path).unwrap_or_default();
    caches.insert(path.to_owned(), names.clone());
    names
}

fn build_registry_node(
    id: &str,
    label: &str,
    open: &HashSet<String>,
    children_cache: &mut std::collections::HashMap<String, Vec<String>>,
    known: &mut Vec<String>,
) -> crate::data::TreeNode {
    build_registry_node_with(id, label, open, known, &mut |path| {
        registry_children_names(path, children_cache)
    })
}

/// Builds only the layers the user has opened. Collapsed nodes get an empty child list as the
/// expand affordance; their real children are listed only when `open` contains the node, so
/// expanding one layer never opens every key in the layer beneath it.
fn build_registry_node_with(
    id: &str,
    label: &str,
    open: &HashSet<String>,
    known: &mut Vec<String>,
    list_children: &mut dyn FnMut(&str) -> Vec<String>,
) -> crate::data::TreeNode {
    let is_root = id == "/";
    known.push(id.to_owned());
    let children = if !open.contains(id) {
        Some(Vec::new())
    } else {
        let names = if is_root {
            vec![
                "HKEY_CLASSES_ROOT".to_owned(),
                "HKEY_CURRENT_CONFIG".to_owned(),
                "HKEY_CURRENT_USER".to_owned(),
                "HKEY_LOCAL_MACHINE".to_owned(),
                "HKEY_USERS".to_owned(),
            ]
        } else {
            list_children(id)
        };
        Some(
            names
                .into_iter()
                .map(|name| {
                    let child_id = if is_root {
                        name.clone()
                    } else {
                        format!("{id}\\{name}")
                    };
                    build_registry_node_with(&child_id, &name, open, known, list_children)
                })
                .collect(),
        )
    };
    crate::data::TreeNode {
        id: Some(id.to_owned()),
        icon: Some("../assets/icons/procs/folder.png".into()),
        cells: vec![label.to_owned(), "-".into()],
        children,
        row_class: None,
        check: None,
        resource: None,
    }
}

fn directory_has_subdirectory(path: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(path) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .metadata()
            .map(|metadata| metadata.is_dir())
            .unwrap_or(false)
    })
}

fn build_fs_node(
    id: &str,
    label: &str,
    modified: &str,
    open: &HashSet<String>,
    cache: &mut std::collections::HashMap<String, Vec<(String, String)>>,
    has_cache: &mut std::collections::HashMap<String, bool>,
    known: &mut Vec<String>,
) -> crate::data::TreeNode {
    let expanded = open.contains(id);
    if expanded && !cache.contains_key(id) {
        cache.insert(
            id.to_owned(),
            crate::windows::storage::storage::list_subdirectories(id),
        );
    }
    let has = if let Some(children) = cache.get(id) {
        let has = !children.is_empty();
        has_cache.insert(id.to_owned(), has);
        has
    } else if let Some(&has) = has_cache.get(id) {
        has
    } else {
        let has = directory_has_subdirectory(id);
        has_cache.insert(id.to_owned(), has);
        has
    };
    if has {
        known.push(id.to_owned());
    }
    let children = if has {
        if expanded {
            let entries = cache.get(id).cloned().unwrap_or_default();
            Some(
                entries
                    .into_iter()
                    .map(|(name, modified)| {
                        let child_path = if id.ends_with('\\') {
                            format!("{id}{name}")
                        } else {
                            format!("{id}\\{name}")
                        };
                        build_fs_node(&child_path, &name, &modified, open, cache, has_cache, known)
                    })
                    .collect(),
            )
        } else {
            // 折叠状态只需表达“存在子项”，真实子项在展开时按需加载。
            Some(Vec::new())
        }
    } else {
        None
    };
    crate::data::TreeNode {
        id: Some(id.to_owned()),
        icon: Some("../assets/icons/procs/folder.png".into()),
        cells: vec![label.to_owned(), modified.to_owned()],
        children,
        row_class: None,
        check: None,
        resource: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_tree_lists_only_opened_layers() {
        let open = HashSet::from(["/".to_owned(), "HKEY_CURRENT_USER".to_owned()]);
        let mut calls = Vec::new();
        let mut known = Vec::new();
        let root = build_registry_node_with("/", "/", &open, &mut known, &mut |path| {
            calls.push(path.to_owned());
            vec!["Software".to_owned(), "Environment".to_owned()]
        });
        assert_eq!(
            calls,
            ["HKEY_CURRENT_USER"],
            "opening HKEY_CURRENT_USER must not enumerate any child key"
        );
        let hives = root.children.as_ref().expect("root hives");
        assert_eq!(hives.len(), 5);
        let current_user = hives
            .iter()
            .find(|node| node.id.as_deref() == Some("HKEY_CURRENT_USER"))
            .expect("HKCU node");
        let children = current_user.children.as_ref().expect("HKCU children");
        assert_eq!(children.len(), 2);
        assert!(
            children
                .iter()
                .all(|node| node.children.as_ref().is_some_and(Vec::is_empty)),
            "collapsed keys expose an expand placeholder without querying their children"
        );
        assert!(known.contains(&"HKEY_CURRENT_USER\\Software".to_owned()));
    }

    #[test]
    fn stale_tree_selection_cannot_override_pending_navigation() {
        let mut app = App::default();
        app.k_fs_dir = "C:\\Target".to_owned();
        app.k_fs_path_text = app.k_fs_dir.clone();
        app.table_selected_key
            .insert("table-fsTree".into(), "C:\\Old".into());
        app.pending_table_select
            .insert("table-fsTree".into(), "C:\\Target".into());

        app.apply_fs_tree_selection();

        assert_eq!(app.k_fs_dir, "C:\\Target");
        assert_eq!(
            app.pending_table_select
                .get("table-fsTree")
                .map(String::as_str),
            Some("C:\\Target"),
            "pending navigation survives until the tree row appears"
        );
    }

    #[test]
    fn left_tree_selection_keeps_the_right_selection_until_new_rows_arrive() {
        let mut app = App::default();
        app.k_fs_dir = "C:\\Old".to_owned();
        app.k_fs_listed_dir = "C:\\Old".to_owned();
        app.table_selected_key
            .insert("table-fsFiles".into(), "C:\\Old\\keep.txt".into());
        app.table_selected.insert("table-fsFiles".into(), Some(0));
        app.table_selected_key
            .insert("table-fsTree".into(), "C:\\New".into());

        app.apply_fs_tree_selection();

        assert_eq!(app.k_fs_dir, "C:\\New");
        assert_eq!(
            app.table_selected_key
                .get("table-fsFiles")
                .map(String::as_str),
            Some("C:\\Old\\keep.txt"),
            "the old right selection must not flash away before the new listing is ready"
        );

        app.pending_table_select
            .insert("table-fsFiles".into(), "C:\\New\\pick.txt".into());
        app.apply_fs_files_result(Ok(vec![vec!["pick.txt".into()]]));
        assert!(!app.table_selected_key.contains_key("table-fsFiles"));
        assert_eq!(
            app.pending_table_select
                .get("table-fsFiles")
                .map(String::as_str),
            Some("C:\\New\\pick.txt"),
            "a pending file selection survives the directory switch"
        );
    }

    #[test]
    fn programmatic_path_expansion_is_not_collapsed_by_tree_sync() {
        let mut app = App::default();
        app.k_fs_open.clear();
        app.k_fs_known = vec!["C:\\".to_owned()];
        app.table_collapsed
            .insert("table-fsTree".into(), HashSet::from(["C:\\".to_owned()]));
        app.k_fs_dir = "C:\\Windows\\System32\\drivers".to_owned();

        app.expand_fs_tree_for_path();
        assert!(
            !app.table_collapsed["table-fsTree"].contains("C:\\"),
            "programmatic expansion updates the visible collapsed state"
        );
        app.sync_fs_tree_expansion();
        assert!(
            app.k_fs_open.contains("C:\\Windows\\System32\\drivers"),
            "path expansion survives the next tree expansion sync"
        );

        app.k_reg_open.clear();
        app.k_reg_known = vec!["HKEY_LOCAL_MACHINE".to_owned()];
        app.table_collapsed.insert(
            "table-regTree".into(),
            HashSet::from(["HKEY_LOCAL_MACHINE".to_owned()]),
        );
        app.expand_registry_tree_for_path("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft");
        assert!(!app.table_collapsed["table-regTree"].contains("HKEY_LOCAL_MACHINE"));
        app.sync_registry_tree_expansion();
        assert!(app.k_reg_open.contains("HKEY_LOCAL_MACHINE"));
        assert!(
            app.k_reg_open
                .contains("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft")
        );
    }

    fn assert_storage_error_pulses_admin_hint(mut app: App) {
        for _ in 0..200 {
            app.poll_storage_jobs();
            if app.admin_hint.tick(std::time::Instant::now()).is_some() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        panic!("storage passive permission error did not trigger the admin hint pulse");
    }

    #[test]
    fn storage_directory_error_routes_to_admin_hint() {
        use crate::application::error::{AppError, PreconditionError};
        use crate::application::operation::{Invocation, PassiveOrigin};
        let mut app = App::default();
        app.elevated = false;
        app.k_fs_dir = "C:\\Denied".to_owned();
        let invocation = Invocation::Passive(PassiveOrigin::AutoRefresh {
            scope: "storage_fs_select".to_owned(),
        });
        app.k_fs_right_job = Some(crate::services::background::OneShot::spawn({
            let invocation = invocation.clone();
            move || {
                (
                    "C:\\Denied".to_owned(),
                    Err(AppError::Precondition(PreconditionError::AdminRequired)),
                    invocation,
                )
            }
        }));
        assert_storage_error_pulses_admin_hint(app);
    }

    #[test]
    fn storage_registry_values_error_routes_to_admin_hint() {
        use crate::application::error::{AppError, PreconditionError};
        use crate::application::operation::{Invocation, PassiveOrigin};
        let mut app = App::default();
        app.elevated = false;
        app.k_reg_path = "HKEY_LOCAL_MACHINE\\SECURITY".to_owned();
        let invocation = Invocation::Passive(PassiveOrigin::AutoRefresh {
            scope: "storage_reg_select".to_owned(),
        });
        app.k_reg_values_job = Some(crate::services::background::OneShot::spawn({
            let invocation = invocation.clone();
            move || {
                (
                    "HKEY_LOCAL_MACHINE\\SECURITY".to_owned(),
                    Err(AppError::Precondition(PreconditionError::AdminRequired)),
                    invocation,
                )
            }
        }));
        assert_storage_error_pulses_admin_hint(app);
    }

    #[test]
    fn storage_pending_error_routes_to_admin_hint() {
        use crate::application::error::{AppError, PreconditionError};
        use crate::application::operation::{Invocation, PassiveOrigin};
        let mut app = App::default();
        app.elevated = false;
        let invocation = Invocation::Passive(PassiveOrigin::AutoRefresh {
            scope: "storage_pending".to_owned(),
        });
        app.k_pending_job = Some(crate::services::background::OneShot::spawn({
            let invocation = invocation.clone();
            move || {
                (
                    Err(AppError::Precondition(PreconditionError::AdminRequired)),
                    invocation,
                )
            }
        }));
        assert_storage_error_pulses_admin_hint(app);
    }

    #[test]
    fn user_tree_selection_still_navigates() {
        let mut app = App::default();
        app.k_fs_dir = "C:\\Old".to_owned();
        app.table_selected_key
            .insert("table-fsTree".into(), "C:\\New".into());

        app.apply_fs_tree_selection();

        assert_eq!(app.k_fs_dir, "C:\\New");
    }
}
