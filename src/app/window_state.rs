//! 主窗口与子窗口尺寸/位置状态管理。

use super::*;

impl App {
    /// 记录用户调整后的窗口大小，防抖保存到配置。
    pub fn note_window_size(
        &mut self,
        key: Option<&str>,
        width: f32,
        height: f32,
        maximized: bool,
        ui: &mut Ui<'_>,
    ) {
        if !width.is_finite() || !height.is_finite() || width < 100.0 || height < 100.0 || maximized
        {
            return;
        }
        let changed = match key {
            None => {
                let changed = (self.main_window_size.0 - width).abs() > 0.5
                    || (self.main_window_size.1 - height).abs() > 0.5;
                if changed {
                    self.main_window_size = (width, height);
                }
                changed
            }
            Some(key) => match self.window_sizes.get(key).copied() {
                Some(old) => {
                    let changed =
                        (old.width - width).abs() > 0.5 || (old.height - height).abs() > 0.5;
                    if changed {
                        self.window_sizes
                            .insert(key.to_owned(), WindowSizePreference { width, height });
                    }
                    changed
                }
                None => {
                    self.window_sizes
                        .insert(key.to_owned(), WindowSizePreference { width, height });
                    true
                }
            },
        };
        if changed {
            let delay = Duration::from_millis(600);
            self.window_save_deadline = Some(Instant::now() + delay);
            ui.request_repaint_after(delay + Duration::from_millis(50));
        }
    }

    pub fn note_window_position(&mut self, main_window: bool, window_id: u64, ui: &mut Ui<'_>) {
        if ui.window_maximized() {
            return;
        }
        let Some(position) = ui.window_position() else {
            return;
        };
        if !position.0.is_finite() || !position.1.is_finite() {
            return;
        }
        let changed = if main_window {
            let changed = self.main_window_pos.is_none_or(|old| {
                (old.0 - position.0).abs() > 0.5 || (old.1 - position.1).abs() > 0.5
            });
            if changed {
                self.main_window_pos = Some(position);
            }
            changed
        } else {
            let previous = self.child_window_positions.get(&window_id).copied();
            let moved = previous.is_none_or(|old| {
                (old.0 - position.0).abs() > 0.5 || (old.1 - position.1).abs() > 0.5
            });
            if moved {
                self.child_window_positions.insert(window_id, position);
                self.last_child_window_id = Some(window_id);
                self.last_child_window_pos = Some(position);
            }
            moved
        };
        if changed {
            let delay = Duration::from_millis(600);
            self.window_save_deadline = Some(Instant::now() + delay);
            ui.request_repaint_after(delay + Duration::from_millis(50));
        }
    }

    pub fn allocate_child_window_position(&mut self, width: f32, height: f32) -> (f32, f32) {
        let step = cascade_step_logical();
        let has_open_previous = self.last_child_window_id.is_some();
        let anchor = self
            .last_child_window_pos
            .or(self.main_window_pos)
            .unwrap_or((step, step));
        let offset = if has_open_previous {
            step
        } else if self.last_child_window_pos.is_some() {
            0.0
        } else {
            step
        };
        let (work_w, work_h) = primary_work_area_logical().unwrap_or((1920.0, 1080.0));
        let max_x = (work_w - width).max(0.0);
        let max_y = (work_h - height).max(0.0);
        let mut x = anchor.0 + offset;
        let mut y = anchor.1 + offset;
        if x > max_x {
            x = step;
        }
        if y > max_y {
            y = step;
        }
        (x.clamp(0.0, max_x), y.clamp(0.0, max_y))
    }
}
