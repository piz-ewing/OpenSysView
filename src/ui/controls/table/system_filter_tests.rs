use super::{is_system_module_cells, row_class_has, selection_content_key};

fn cells(task_path: &str, exe: &str, company: &str) -> Vec<String> {
    vec![
        task_path.to_owned(),
        String::new(),
        String::new(),
        String::new(),
        exe.to_owned(),
        company.to_owned(),
        String::new(),
        String::new(),
    ]
}

#[test]
fn page_fallback_redirects_unconsumed_typing_and_backspace_without_focus() {
    struct Harness {
        app: crate::app::App,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.page_filter_hosts.clear();
            self.app.filter_redirect_this_pass = false;
            self.app
                .table_pane(ui, "test-fallback", "test-fallback", true);
            self.app.apply_page_filter_fallback(ui);
        }
    }
    let make_app = |filter: &str| {
        let mut app = crate::app::App::default();
        app.settings.table_typing_focus_filter = true;
        let def = crate::data::TableDef {
            cols: vec![crate::data::Col {
                t: "Name".into(),
                w: 200.0,
            }],
            rows: vec![vec!["alpha".into()]],
            ..Default::default()
        };
        app.data
            .tables
            .insert("test-fallback".into(), std::sync::Arc::new(def));
        app.table_filter
            .insert("test-fallback".into(), filter.to_owned());
        app
    };
    let Ok(mut target) = cpui::Offscreen::new(800.0, 400.0, 1.0) else {
        return;
    };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    let mut harness = Harness {
        app: make_app("al"),
    };
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    ctx.input.shortcuts.push(cpui::Shortcut::new('p'));
    ctx.input.text.push_str("p");
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-fallback")
            .map(String::as_str),
        Some("alp"),
        "unfocused page typing should be routed into the default filter"
    );
    assert!(
        harness
            .app
            .filter_responses
            .get("test-fallback")
            .is_some_and(|response| response.focused()),
        "default filter should take focus after fallback input"
    );

    let mut harness = Harness {
        app: make_app("alp"),
    };
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    ctx.input.keys.push(cpui::Key::Backspace);
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-fallback")
            .map(String::as_str),
        Some("al"),
        "Backspace should trigger the default filter and edit its tail"
    );
    assert!(
        harness
            .app
            .filter_responses
            .get("test-fallback")
            .is_some_and(|response| response.focused()),
        "default filter should take focus after Backspace"
    );

    let mut harness = Harness { app: make_app("a") };
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    ctx.input.keys.push(cpui::Key::Backspace);
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-fallback")
            .map(String::as_str),
        Some(""),
        "Backspace should clear the last filter character"
    );
    assert!(
        harness
            .app
            .table_responses
            .get("test-fallback")
            .is_some_and(|response| response.focused()),
        "clearing the filter with Backspace should leave focus on the table"
    );

    let mut harness = Harness { app: make_app("") };
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    ctx.input.keys.push(cpui::Key::Backspace);
    ctx.frame(&mut target, &mut harness);
    assert!(
        !harness
            .app
            .filter_responses
            .get("test-fallback")
            .is_some_and(|response| response.focused()),
        "Backspace should not focus an empty filter"
    );
}

#[test]
fn page_fallback_uses_first_filter_when_page_has_multiple_filters() {
    struct Harness {
        app: crate::app::App,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.page_filter_hosts.clear();
            self.app.filter_redirect_this_pass = false;
            self.app.table_pane(ui, "test-first", "test-first", true);
            self.app.table_pane(ui, "test-second", "test-second", true);
            self.app.apply_page_filter_fallback(ui);
        }
    }
    fn add_table(app: &mut crate::app::App, key: &str) {
        let def = crate::data::TableDef {
            cols: vec![crate::data::Col {
                t: "Name".into(),
                w: 200.0,
            }],
            rows: vec![vec!["alpha".into()]],
            ..Default::default()
        };
        app.data.tables.insert(key.into(), std::sync::Arc::new(def));
    }
    let mut app = crate::app::App::default();
    app.settings.table_typing_focus_filter = true;
    add_table(&mut app, "test-first");
    add_table(&mut app, "test-second");
    let Ok(mut target) = cpui::Offscreen::new(800.0, 400.0, 1.0) else {
        return;
    };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    let mut harness = Harness { app };
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    ctx.input.shortcuts.push(cpui::Shortcut::new('x'));
    ctx.input.text.push_str("x");
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-first")
            .map(String::as_str),
        Some("x"),
        "fallback should target the first rendered filter when multiple exist"
    );
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-second")
            .map(String::as_str),
        Some(""),
        "later filters should remain untouched by page fallback"
    );
    assert!(
        harness
            .app
            .filter_responses
            .get("test-first")
            .is_some_and(|response| response.focused()),
        "first filter should receive focus after fallback input"
    );
}

#[test]
fn backspace_on_focused_table_clearing_single_char_keeps_table_focus() {
    struct Harness {
        app: crate::app::App,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.table_pane(ui, "test-filter", "test-filter", true);
        }
    }
    let Ok(mut target) = cpui::Offscreen::new(800.0, 400.0, 1.0) else {
        return;
    };
    let mut app = crate::app::App::default();
    app.settings.table_typing_focus_filter = true;
    let def = crate::data::TableDef {
        cols: vec![crate::data::Col {
            t: "Name".into(),
            w: 200.0,
        }],
        rows: vec![vec!["alpha".into()], vec!["beta".into()]],
        ..Default::default()
    };
    app.data
        .tables
        .insert("test-filter".into(), std::sync::Arc::new(def));
    app.table_filter.insert("test-filter".into(), "a".into());
    let mut harness = Harness { app };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    let rect = harness
        .app
        .table_responses
        .get("test-filter")
        .expect("table response")
        .rect();
    let click = (rect.x + rect.w / 2.0, rect.y + rect.h / 2.0);
    ctx.input.pointer = Some(click);
    ctx.input.pressed = true;
    ctx.input.down = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = false;
    ctx.input.down = false;
    ctx.frame(&mut target, &mut harness);
    assert!(
        harness
            .app
            .table_responses
            .get("test-filter")
            .is_some_and(|r| r.focused())
    );
    ctx.input
        .push_shortcut(cpui::Shortcut::new(cpui::Key::Backspace));
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-filter")
            .map(String::as_str),
        Some("")
    );
    assert!(
        harness
            .app
            .table_responses
            .get("test-filter")
            .is_some_and(|r| r.focused()),
        "clearing the filter from a focused table should keep focus on the table"
    );
}

#[test]
fn page_fallback_prefers_active_filter_panel_over_first_filter() {
    struct Harness {
        app: crate::app::App,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.page_filter_hosts.clear();
            self.app.filter_redirect_this_pass = false;
            let previous = self.app.filter_panel_context.replace("upper-panel".into());
            self.app.table_pane(ui, "test-upper", "test-upper", true);
            self.app.filter_panel_context = Some("lower-panel".into());
            self.app.table_pane(ui, "test-lower", "test-lower", true);
            self.app.filter_panel_context = previous;
            self.app.apply_page_filter_fallback(ui);
        }
    }
    fn add_table(app: &mut crate::app::App, key: &str) {
        let def = crate::data::TableDef {
            cols: vec![crate::data::Col {
                t: "Name".into(),
                w: 200.0,
            }],
            rows: vec![vec!["alpha".into()]],
            ..Default::default()
        };
        app.data.tables.insert(key.into(), std::sync::Arc::new(def));
    }
    let mut app = crate::app::App::default();
    app.settings.table_typing_focus_filter = true;
    add_table(&mut app, "test-upper");
    add_table(&mut app, "test-lower");
    let Ok(mut target) = cpui::Offscreen::new(800.0, 400.0, 1.0) else {
        return;
    };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    let mut harness = Harness { app };
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    harness.app.note_filter_panel_interaction("lower-panel");
    ctx.input.shortcuts.push(cpui::Shortcut::new('x'));
    ctx.input.text.push_str("x");
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-upper")
            .map(String::as_str),
        Some(""),
        "the upper panel filter should not receive input when the lower panel is active"
    );
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-lower")
            .map(String::as_str),
        Some("x"),
        "fallback should target the active panel's filter when multiple exist"
    );
    assert!(
        harness
            .app
            .filter_responses
            .get("test-lower")
            .is_some_and(|response| response.focused()),
        "active panel filter should receive focus"
    );
}

#[test]
fn active_panel_without_filter_does_not_fall_back_to_other_panel() {
    struct Harness {
        app: crate::app::App,
        lower_present: bool,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.page_filter_hosts.clear();
            self.app.filter_redirect_this_pass = false;
            let previous = self.app.filter_panel_context.replace("upper-panel".into());
            self.app.table_pane(ui, "test-upper", "test-upper", true);
            self.app.filter_panel_context = previous;
            if self.lower_present {
                self.app.mark_filter_panel_present("lower-panel");
            }
            self.app.apply_page_filter_fallback(ui);
        }
    }
    let mut app = crate::app::App::default();
    app.settings.table_typing_focus_filter = true;
    let def = crate::data::TableDef {
        cols: vec![crate::data::Col {
            t: "Name".into(),
            w: 200.0,
        }],
        rows: vec![vec!["alpha".into()]],
        ..Default::default()
    };
    app.data
        .tables
        .insert("test-upper".into(), std::sync::Arc::new(def));
    let Ok(mut target) = cpui::Offscreen::new(800.0, 400.0, 1.0) else {
        return;
    };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    let mut harness = Harness {
        app,
        lower_present: false,
    };
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    harness.app.note_filter_panel_interaction("lower-panel");
    harness.lower_present = true;
    ctx.input.shortcuts.push(cpui::Shortcut::new('x'));
    ctx.input.text.push_str("x");
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-upper")
            .map(String::as_str),
        Some(""),
        "typing in a panel without a filter should not jump to another panel's filter"
    );
    assert!(
        !harness
            .app
            .filter_responses
            .get("test-upper")
            .is_some_and(|response| response.focused()),
        "another panel's filter should not take focus"
    );
}

#[test]
fn backspace_on_focused_table_with_empty_filter_stays_on_table() {
    struct Harness {
        app: crate::app::App,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.table_pane(ui, "test-filter", "test-filter", true);
        }
    }
    let Ok(mut target) = cpui::Offscreen::new(800.0, 400.0, 1.0) else {
        return;
    };
    let mut app = crate::app::App::default();
    app.settings.table_typing_focus_filter = true;
    let def = crate::data::TableDef {
        cols: vec![crate::data::Col {
            t: "Name".into(),
            w: 200.0,
        }],
        rows: vec![vec!["alpha".into()], vec!["beta".into()]],
        ..Default::default()
    };
    app.data
        .tables
        .insert("test-filter".into(), std::sync::Arc::new(def));
    let mut harness = Harness { app };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    let rect = harness
        .app
        .table_responses
        .get("test-filter")
        .expect("table response")
        .rect();
    let click = (rect.x + rect.w / 2.0, rect.y + rect.h / 2.0);
    ctx.input.pointer = Some(click);
    ctx.input.pressed = true;
    ctx.input.down = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = false;
    ctx.input.down = false;
    ctx.frame(&mut target, &mut harness);
    assert!(
        harness
            .app
            .table_responses
            .get("test-filter")
            .is_some_and(|response| response.focused()),
        "table should own keyboard focus"
    );
    ctx.input
        .push_shortcut(cpui::Shortcut::new(cpui::Key::Backspace));
    ctx.frame(&mut target, &mut harness);
    assert!(
        harness
            .app
            .table_responses
            .get("test-filter")
            .is_some_and(|response| response.focused()),
        "table should keep focus when Backspace is pressed on an empty filter"
    );
    assert!(
        !harness
            .app
            .filter_responses
            .get("test-filter")
            .is_some_and(|response| response.focused()),
        "empty filter should not take focus from Backspace"
    );
}

#[test]
fn clearing_filter_returns_focus_when_filtered_rows_become_visible_again() {
    struct Harness {
        app: crate::app::App,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.page_filter_hosts.clear();
            self.app.filter_redirect_this_pass = false;
            self.app.table_pane(ui, "test-filter", "test-filter", true);
            self.app.apply_page_filter_fallback(ui);
        }
    }
    let Ok(mut target) = cpui::Offscreen::new(800.0, 400.0, 1.0) else {
        return;
    };
    let mut app = crate::app::App::default();
    app.settings.table_typing_focus_filter = true;
    let def = crate::data::TableDef {
        cols: vec![crate::data::Col {
            t: "Name".into(),
            w: 200.0,
        }],
        rows: vec![vec!["alpha".into()], vec!["beta".into()]],
        ..Default::default()
    };
    app.data
        .tables
        .insert("test-filter".into(), std::sync::Arc::new(def));
    app.table_filter.insert("test-filter".into(), "z".into());
    let mut harness = Harness { app };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    let filter_rect = harness
        .app
        .filter_responses
        .get("test-filter")
        .expect("filter response")
        .rect();
    let click = (
        filter_rect.x + filter_rect.w / 2.0,
        filter_rect.y + filter_rect.h / 2.0,
    );
    ctx.input.pointer = Some(click);
    ctx.input.pressed = true;
    ctx.input.down = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = false;
    ctx.input.down = false;
    ctx.frame(&mut target, &mut harness);
    assert!(
        harness
            .app
            .filter_responses
            .get("test-filter")
            .is_some_and(|r| r.focused())
    );
    ctx.input
        .push_shortcut(cpui::Shortcut::new(cpui::Key::Backspace));
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-filter")
            .map(String::as_str),
        Some("")
    );
    assert!(
        harness
            .app
            .table_responses
            .get("test-filter")
            .is_some_and(|r| r.focused()),
        "clearing the filter should return focus to the table once rows are visible again"
    );
}

#[test]
fn stable_row_keys_keep_selection_across_row_reorder() {
    struct Harness {
        app: crate::app::App,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.page_filter_hosts.clear();
            self.app.table_pane(ui, "test-order", "test-order", false);
        }
    }
    fn def(rows: &[(&str, &str)]) -> crate::data::TableDef {
        crate::data::TableDef {
            cols: vec![crate::data::Col {
                t: "Name".into(),
                w: 200.0,
            }],
            rows: rows.iter().map(|(name, _)| vec![(*name).into()]).collect(),
            row_keys: rows.iter().map(|(_, key)| (*key).into()).collect(),
            ..Default::default()
        }
    }
    let Ok(mut target) = cpui::Offscreen::new(400.0, 200.0, 1.0) else {
        return;
    };
    let mut app = crate::app::App::default();
    app.data.tables.insert(
        "test-order".into(),
        std::sync::Arc::new(def(&[("alpha", "k-a"), ("beta", "k-b"), ("gamma", "k-c")])),
    );
    app.table_selected.insert("test-order".into(), Some(1));
    app.table_row_selection
        .insert("test-order".into(), std::collections::BTreeSet::from([1]));
    app.table_sort
        .insert("test-order".into(), Some(cpui::Sort::ascending(0)));
    let mut harness = Harness { app };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_selected_key
            .get("test-order")
            .map(String::as_str),
        Some("k-b")
    );
    // alpha 改名为 zeta，排序后 beta 应该从新位置 0 被钉回原来的显示位置 1。
    harness.app.data.tables.insert(
        "test-order".into(),
        std::sync::Arc::new(def(&[("zeta", "k-a"), ("beta", "k-b"), ("gamma", "k-c")])),
    );
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_selected
            .get("test-order")
            .copied()
            .flatten(),
        Some(1),
        "selected row should stay at the same displayed position after re-sorting"
    );
    assert_eq!(
        harness
            .app
            .table_selected_key
            .get("test-order")
            .map(String::as_str),
        Some("k-b"),
        "selected identity should remain the same row key"
    );
    assert_eq!(
        harness
            .app
            .table_row_selection
            .get("test-order")
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .collect::<Vec<_>>(),
        vec![1],
        "row selection set should remain at the same displayed position"
    );
}

#[test]
fn content_selection_memory_keeps_selected_row_without_row_keys_and_clears_when_removed() {
    struct Harness {
        app: crate::app::App,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.page_filter_hosts.clear();
            self.app
                .table_pane(ui, "test-content", "test-content", false);
        }
    }
    fn def(rows: &[&str]) -> crate::data::TableDef {
        crate::data::TableDef {
            cols: vec![crate::data::Col {
                t: "Name".into(),
                w: 200.0,
            }],
            rows: rows.iter().map(|name| vec![(*name).into()]).collect(),
            ..Default::default()
        }
    }
    let Ok(mut target) = cpui::Offscreen::new(400.0, 200.0, 1.0) else {
        return;
    };
    let mut app = crate::app::App::default();
    app.data.tables.insert(
        "test-content".into(),
        std::sync::Arc::new(def(&["alpha", "beta", "gamma"])),
    );
    app.table_selected.insert("test-content".into(), Some(1));
    let mut harness = Harness { app };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    let beta_key = selection_content_key(&["beta".to_owned()]);
    assert_eq!(
        harness
            .app
            .table_selected_key
            .get("test-content")
            .map(String::as_str),
        Some(beta_key.as_str())
    );
    // 没有任何 row_keys 时，裸行重排后仍按内容找回 beta，并钉回原显示位置。
    harness.app.data.tables.insert(
        "test-content".into(),
        std::sync::Arc::new(def(&["gamma", "alpha", "beta"])),
    );
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_selected
            .get("test-content")
            .copied()
            .flatten(),
        Some(1)
    );
    assert_eq!(
        harness
            .app
            .table_selected_key
            .get("test-content")
            .map(String::as_str),
        Some(beta_key.as_str())
    );
    // 选中条目消失后恢复为未选中，不能落到同索引的另一条内容上。
    harness.app.data.tables.insert(
        "test-content".into(),
        std::sync::Arc::new(def(&["gamma", "alpha"])),
    );
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_selected
            .get("test-content")
            .copied()
            .flatten(),
        None
    );
    assert!(!harness.app.table_selected_key.contains_key("test-content"));
}

#[test]
fn flat_table_selection_memory_tracks_content_and_clears_when_removed() {
    struct Harness {
        app: crate::app::App,
        rows: Vec<Vec<String>>,
        selected: Option<usize>,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            let cols = vec![crate::data::Col {
                t: "Name".into(),
                w: 200.0,
            }];
            let _ = self.app.render_flat_table(
                ui,
                "test-flat",
                &cols,
                &self.rows,
                None,
                true,
                23.0,
                &mut self.selected,
                None,
            );
        }
    }
    let Ok(mut target) = cpui::Offscreen::new(400.0, 200.0, 1.0) else {
        return;
    };
    let mut harness = Harness {
        app: crate::app::App::default(),
        rows: vec![
            vec!["alpha".into()],
            vec!["beta".into()],
            vec!["gamma".into()],
        ],
        selected: Some(1),
    };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    ctx.frame(&mut target, &mut harness);
    harness.rows = vec![
        vec!["gamma".into()],
        vec!["alpha".into()],
        vec!["beta".into()],
    ];
    ctx.frame(&mut target, &mut harness);
    assert_eq!(harness.selected, Some(2));
    assert_eq!(
        harness
            .app
            .table_selected_key
            .get("test-flat")
            .map(String::as_str),
        Some(selection_content_key(&["beta".to_owned()]).as_str())
    );
    harness.rows = vec![vec!["gamma".into()], vec!["alpha".into()]];
    ctx.frame(&mut target, &mut harness);
    assert_eq!(harness.selected, None);
    assert!(!harness.app.table_selected_key.contains_key("test-flat"));
}

#[test]
fn filter_selection_restores_pre_filter_row_and_post_filter_selection_cancels_it() {
    struct Harness {
        app: crate::app::App,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.page_filter_hosts.clear();
            self.app.filter_redirect_this_pass = false;
            self.app.table_pane(ui, "test-filter", "test-filter", true);
            self.app.apply_page_filter_fallback(ui);
        }
    }
    fn make_app(selected: Option<usize>) -> crate::app::App {
        let mut app = crate::app::App::default();
        app.settings.table_typing_focus_filter = true;
        let def = crate::data::TableDef {
            cols: vec![crate::data::Col {
                t: "Name".into(),
                w: 200.0,
            }],
            rows: vec![vec!["alpha".into()], vec!["beta".into()]],
            ..Default::default()
        };
        app.data
            .tables
            .insert("test-filter".into(), std::sync::Arc::new(def));
        app.table_selected.insert("test-filter".into(), selected);
        app
    }
    fn click(
        ctx: &mut cpui::Context,
        target: &mut cpui::Offscreen,
        harness: &mut Harness,
        point: (f32, f32),
    ) {
        ctx.input.pointer = Some(point);
        ctx.frame(target, harness);
        ctx.input.pressed = true;
        ctx.input.down = true;
        ctx.frame(target, harness);
        ctx.input.pressed = false;
        ctx.input.down = false;
        ctx.input.released = true;
        ctx.frame(target, harness);
        ctx.input.released = false;
        ctx.input.pointer = Some((point.0 + 1.0, point.1));
        ctx.frame(target, harness);
    }
    fn type_char(
        ctx: &mut cpui::Context,
        target: &mut cpui::Offscreen,
        harness: &mut Harness,
        ch: char,
    ) {
        let mut text = String::new();
        text.push(ch);
        ctx.input.shortcuts.push(cpui::Shortcut::new(ch));
        ctx.input.text.push_str(&text);
        ctx.frame(target, harness);
    }
    let Ok(mut target) = cpui::Offscreen::new(800.0, 400.0, 1.0) else {
        return;
    };
    let mut ctx = cpui::Context::new(cpui::Theme::light());

    // 1. 过滤前选中 beta（索引 1），输入 b 过滤后再用 Backspace 删空，应恢复到 beta。
    let mut harness = Harness {
        app: make_app(Some(1)),
    };
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    let filter_rect = harness
        .app
        .filter_responses
        .get("test-filter")
        .expect("filter response")
        .rect();
    click(
        &mut ctx,
        &mut target,
        &mut harness,
        (
            filter_rect.x + filter_rect.w / 2.0,
            filter_rect.y + filter_rect.h / 2.0,
        ),
    );
    type_char(&mut ctx, &mut target, &mut harness, 'b');
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-filter")
            .map(String::as_str),
        Some("b")
    );
    ctx.input
        .push_shortcut(cpui::Shortcut::new(cpui::Key::Backspace));
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-filter")
            .map(String::as_str),
        Some("")
    );
    assert_eq!(
        harness
            .app
            .table_selected
            .get("test-filter")
            .copied()
            .flatten(),
        Some(1),
        "clearing the filter should restore the row selected before filtering"
    );

    // 2. 过滤后用户重新选择了其他项，则过滤前的记录作废，删空过滤词后不选中任何项。
    let mut harness = Harness {
        app: make_app(Some(1)),
    };
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    let filter_rect = harness
        .app
        .filter_responses
        .get("test-filter")
        .expect("filter response")
        .rect();
    click(
        &mut ctx,
        &mut target,
        &mut harness,
        (
            filter_rect.x + filter_rect.w / 2.0,
            filter_rect.y + filter_rect.h / 2.0,
        ),
    );
    type_char(&mut ctx, &mut target, &mut harness, 'b');
    let table_rect = harness
        .app
        .table_responses
        .get("test-filter")
        .expect("table response")
        .rect();
    click(
        &mut ctx,
        &mut target,
        &mut harness,
        (
            table_rect.x + table_rect.w / 2.0,
            table_rect.y + table_rect.h / 2.0,
        ),
    );
    ctx.input.keys.push(cpui::Key::Down);
    ctx.frame(&mut target, &mut harness);
    assert!(
        harness
            .app
            .filter_selection_before
            .get("test-filter")
            .is_none(),
        "selecting a row after filtering should invalidate the pre-filter record"
    );
    ctx.input
        .push_shortcut(cpui::Shortcut::new(cpui::Key::Backspace));
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-filter")
            .map(String::as_str),
        Some("")
    );
    assert_eq!(
        harness
            .app
            .table_selected
            .get("test-filter")
            .copied()
            .flatten(),
        None,
        "a post-filter selection should leave no selection when the filter is cleared"
    );
}

#[test]
fn escape_twice_from_history_popup_returns_focus_to_table() {
    struct Harness {
        app: crate::app::App,
        filter: String,
        history_open: bool,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.page_filter_hosts.clear();
            self.app.filter_redirect_this_pass = false;
            self.app.table_pane(ui, "test-filter", "test-filter", false);
            self.app.begin_filter_input(ui, "test-filter");
            let history = vec!["alpha".to_owned(), "beta".to_owned()];
            let placeholder = String::new();
            let tooltip = String::new();
            let field = crate::ui::controls::completion::completion_field(
                ui,
                "test-history",
                &mut self.filter,
                &history,
                &mut self.history_open,
                &placeholder,
                &tooltip,
                false,
                24.0,
                true,
            );
            let value = self.filter.clone();
            self.app
                .register_filter_input(ui, "test-filter", &field.response, &value);
            self.app.apply_page_filter_fallback(ui);
        }
    }
    let Ok(mut target) = cpui::Offscreen::new(800.0, 400.0, 1.0) else {
        return;
    };
    let mut app = crate::app::App::default();
    app.settings.table_typing_focus_filter = true;
    let def = crate::data::TableDef {
        cols: vec![crate::data::Col {
            t: "Name".into(),
            w: 200.0,
        }],
        rows: vec![vec!["alpha".into()], vec!["beta".into()]],
        ..Default::default()
    };
    app.data
        .tables
        .insert("test-filter".into(), std::sync::Arc::new(def));
    let mut harness = Harness {
        app,
        filter: String::new(),
        history_open: false,
    };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    let filter_rect = harness
        .app
        .filter_responses
        .get("test-filter")
        .expect("filter response")
        .rect();
    let click = (
        filter_rect.x + filter_rect.w / 2.0,
        filter_rect.y + filter_rect.h / 2.0,
    );
    ctx.input.pointer = Some(click);
    ctx.input.pressed = true;
    ctx.input.down = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = false;
    ctx.input.down = false;
    ctx.frame(&mut target, &mut harness);
    ctx.input.shortcuts.push(cpui::Shortcut::new('a'));
    ctx.input.text.push('a');
    ctx.frame(&mut target, &mut harness);
    assert_eq!(harness.filter, "a");
    ctx.input.keys.push(cpui::Key::Escape);
    ctx.frame(&mut target, &mut harness);
    ctx.input.keys.push(cpui::Key::Escape);
    ctx.frame(&mut target, &mut harness);
    assert!(
        harness
            .app
            .table_responses
            .get("test-filter")
            .is_some_and(|r| r.focused()),
        "second Escape should return focus to the table"
    );
}

#[test]
fn typing_on_focused_table_redirects_to_filter_and_escape_returns_focus() {
    struct Harness {
        app: crate::app::App,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.table_pane(ui, "test-filter", "test-filter", true);
        }
    }
    let Ok(mut target) = cpui::Offscreen::new(800.0, 400.0, 1.0) else {
        return;
    };
    let mut app = crate::app::App::default();
    app.settings.table_typing_focus_filter = true;
    let def = crate::data::TableDef {
        cols: vec![
            crate::data::Col {
                t: "Name".into(),
                w: 200.0,
            },
            crate::data::Col {
                t: "Value".into(),
                w: 200.0,
            },
        ],
        rows: vec![
            vec!["alpha".into(), "1".into()],
            vec!["beta".into(), "2".into()],
        ],
        ..Default::default()
    };
    app.data
        .tables
        .insert("test-filter".into(), std::sync::Arc::new(def));
    app.table_filter.insert("test-filter".into(), "al".into());
    let mut harness = Harness { app };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    let rect = harness
        .app
        .table_responses
        .get("test-filter")
        .expect("table response")
        .rect();
    assert!(rect.w > 0.0 && rect.h > 0.0);
    let click = (rect.x + rect.w / 2.0, rect.y + rect.h / 2.0);
    ctx.input.pointer = Some(click);
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = true;
    ctx.input.down = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = false;
    ctx.input.down = false;
    ctx.input.released = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.released = false;
    ctx.input.pointer = Some((click.0 + 1.0, click.1));
    ctx.frame(&mut target, &mut harness);
    assert!(
        harness
            .app
            .table_responses
            .get("test-filter")
            .is_some_and(|response| response.focused()),
        "table should own keyboard focus"
    );
    ctx.input.text.push_str("p");
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-filter")
            .map(String::as_str),
        Some("alp"),
        "typed text should be appended to the table filter"
    );
    assert!(
        harness
            .app
            .filter_responses
            .get("test-filter")
            .is_some_and(|response| response.focused()),
        "filter input should receive focus after redirect"
    );
    ctx.input.keys.push(cpui::Key::Escape);
    ctx.frame(&mut target, &mut harness);
    assert!(
        harness
            .app
            .table_responses
            .get("test-filter")
            .is_some_and(|response| response.focused()),
        "Escape in filter should return focus to the table"
    );
    assert_eq!(
        harness
            .app
            .table_selected
            .get("test-filter")
            .copied()
            .flatten(),
        None,
        "Escape should return to the list without selecting a row"
    );
    ctx.input
        .push_shortcut(cpui::Shortcut::new(cpui::Key::Backspace));
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-filter")
            .map(String::as_str),
        Some("al"),
        "Backspace on focused table should edit the tail of the filter"
    );
    assert!(
        harness
            .app
            .filter_responses
            .get("test-filter")
            .is_some_and(|response| response.focused()),
        "filter should be focused after Backspace redirect"
    );
    ctx.input
        .push_shortcut(cpui::Shortcut::new(cpui::Key::Backspace));
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-filter")
            .map(String::as_str),
        Some("a")
    );
    assert!(
        harness
            .app
            .filter_responses
            .get("test-filter")
            .is_some_and(|response| response.focused()),
        "filter should stay focused while it still has text"
    );
    ctx.input
        .push_shortcut(cpui::Shortcut::new(cpui::Key::Backspace));
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_filter
            .get("test-filter")
            .map(String::as_str),
        Some("")
    );
    assert!(
        harness
            .app
            .table_responses
            .get("test-filter")
            .is_some_and(|response| response.focused()),
        "clearing the filter with Backspace should return focus to the table"
    );
}

#[test]
fn empty_wfp_and_netdispatch_tables_open_context_menu() {
    struct Harness {
        app: crate::app::App,
        key: &'static str,
        host: &'static str,
        open: bool,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            let mut def = self.app.data.tables.get(self.key).unwrap().as_ref().clone();
            def.rows.clear();
            self.app.table_pane_def(ui, self.host, &def, true);
            self.open = ui.context_menu_open();
        }
    }
    for (key, host) in [
        ("notifyCallbacks", "table-notifyCallbacks"),
        ("drivers", "table-drivers"),
        ("services", "table-services"),
        ("tasks", "table-tasks"),
        ("startupItems", "table-startupItems"),
        ("hotkeys", "table-hotkeys"),
        ("kdebugCallbacks", "table-kdebugCallbacks"),
        ("firewall", "table-firewall"),
        ("routes", "table-routes"),
        ("wfpCallouts", "table-wfpCallouts"),
        ("afd", "table-afd"),
        ("tdx", "table-tdx"),
        ("nsiproxy", "table-nsiproxy"),
        ("tcpip", "table-tcpip"),
        ("ndis", "table-ndis"),
        ("memSearch", "table-memSearch"),
        ("scanGeneral", "table-scanGeneral"),
        ("scanStringsPE", "table-scanStringsPE"),
        ("summaryUp", "table-summaryUp"),
        ("summaryDown", "table-summaryDown"),
        ("headers", "table-headers"),
        ("sections", "table-sections"),
        ("importTable", "table-import"),
        ("importFuncs", "table-importFuncs"),
        ("exportTable", "table-export"),
        ("exportFuncs", "table-exportFuncs"),
        ("resources", "table-resources"),
        ("reloc", "table-reloc"),
        ("relocItems", "table-relocItems"),
        ("debug", "table-debug"),
        ("scanElfSummary", "table-scanElfSummary"),
        ("scanElfHeader", "table-scanElfHeader"),
        ("scanElfPrograms", "table-scanElfPrograms"),
        ("scanElfSections", "table-scanElfSections"),
        ("scanElfSymbols", "table-scanElfSymbols"),
        ("scanElfDynamic", "table-scanElfDynamic"),
        ("scanElfNotes", "table-scanElfNotes"),
        ("scanElfRelocs", "table-scanElfRelocs"),
        ("scanStringsElf", "table-scanStringsElf"),
        ("scanMachOSummary", "table-scanMachOSummary"),
        ("scanMachOHeader", "table-scanMachOHeader"),
        ("scanMachOLoad", "table-scanMachOLoad"),
        ("scanMachOSegments", "table-scanMachOSegments"),
        ("scanMachOSections", "table-scanMachOSections"),
        ("scanMachOSymbols", "table-scanMachOSymbols"),
        ("scanMachORelocs", "table-scanMachORelocs"),
        ("scanStringsMachO", "table-scanStringsMachO"),
    ] {
        let mut target = match cpui::Offscreen::new(800.0, 400.0, 1.0) {
            Ok(t) => t,
            Err(_) => return,
        };
        let mut ctx = cpui::Context::new(cpui::Theme::light());
        let mut app = Harness {
            app: crate::app::App::default(),
            key,
            host,
            open: false,
        };
        ctx.input.pointer = None;
        ctx.frame(&mut target, &mut app);
        ctx.input.pointer = Some((100.0, 100.0));
        ctx.frame(&mut target, &mut app);
        ctx.input.pointer = Some((100.0, 100.0));
        ctx.input.secondary = true;
        ctx.frame(&mut target, &mut app);
        assert!(app.open, "empty table menu should open for {host}");
        ctx.input.secondary = false;
        ctx.frame(&mut target, &mut app);
    }
}

#[test]
fn empty_scan_tables_open_context_menu() {
    struct Harness {
        app: crate::app::App,
        key: &'static str,
        host: &'static str,
        open: bool,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            let mut def = self.app.data.tables.get(self.key).unwrap().as_ref().clone();
            def.rows.clear();
            self.app.table_pane_def(ui, self.host, &def, true);
            self.open = ui.context_menu_open();
        }
    }
    for (key, host) in [
        ("memSearch", "table-memSearch"),
        ("scanGeneral", "table-scanGeneral"),
        ("scanStringsPE", "table-scanStringsPE"),
    ] {
        let mut target = match cpui::Offscreen::new(800.0, 400.0, 1.0) {
            Ok(t) => t,
            Err(_) => return,
        };
        let mut ctx = cpui::Context::new(cpui::Theme::light());
        let mut app = Harness {
            app: crate::app::App::default(),
            key,
            host,
            open: false,
        };
        ctx.input.pointer = None;
        ctx.frame(&mut target, &mut app);
        ctx.input.pointer = Some((100.0, 140.0));
        ctx.frame(&mut target, &mut app);
        ctx.input.pointer = Some((100.0, 140.0));
        ctx.input.secondary = true;
        ctx.frame(&mut target, &mut app);
        assert!(app.open, "empty table menu should open for {host}");
        ctx.input.secondary = false;
        ctx.frame(&mut target, &mut app);
    }
}

#[test]
fn all_empty_tables_with_menu_open_context_menu() {
    struct Harness {
        app: crate::app::App,
        key: String,
        host: String,
        open: bool,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            let mut def = self
                .app
                .data
                .tables
                .get(&self.key)
                .unwrap()
                .as_ref()
                .clone();
            def.rows.clear();
            self.app.table_pane_def(ui, &self.host, &def, true);
            self.open = ui.context_menu_open();
        }
    }
    let default_app = crate::app::App::default();
    let cases: Vec<(String, String)> = default_app
        .data
        .tables
        .iter()
        .filter(|(_, def)| def.menu.as_deref().is_some_and(|menu| !menu.is_empty()))
        .map(|(key, _)| (key.clone(), format!("table-{key}")))
        .collect();
    assert!(!cases.is_empty());
    for (key, host) in cases {
        let mut target = match cpui::Offscreen::new(800.0, 400.0, 1.0) {
            Ok(t) => t,
            Err(_) => return,
        };
        let mut ctx = cpui::Context::new(cpui::Theme::light());
        let mut app = Harness {
            app: crate::app::App::default(),
            key: key.clone(),
            host: host.clone(),
            open: false,
        };
        ctx.input.pointer = None;
        ctx.frame(&mut target, &mut app);
        ctx.input.pointer = Some((100.0, 100.0));
        ctx.frame(&mut target, &mut app);
        ctx.input.pointer = Some((100.0, 100.0));
        ctx.input.secondary = true;
        ctx.frame(&mut target, &mut app);
        assert!(app.open, "empty table menu should open for {key}");
        ctx.input.secondary = false;
        ctx.frame(&mut target, &mut app);
    }
}

#[test]
fn combined_row_classes_match_individual_tokens() {
    let class = Some("row-yellow row-green-name");
    assert!(row_class_has(class, "row-yellow"));
    assert!(row_class_has(class, "row-green-name"));
    assert!(!row_class_has(class, "row-red"));
    assert!(!row_class_has(None, "row-yellow"));
}

#[test]
fn task_filter_hides_only_microsoft_company_tasks() {
    // 第 4 列是动作路径，第 5 列是公司；第 0 列是任务路径。
    assert!(!is_system_module_cells(
        &cells(
            r"\NVIDIA App SelfUpdate_{B2FE}",
            r"C:\Program Files\NVIDIA Corporation\NVIDIA App\CEF\NVIDIA App.exe",
            "NVIDIA Corporation",
        ),
        4,
        Some(5),
    ));
    assert!(!is_system_module_cells(
        &cells(
            r"\GoogleSystem\GoogleUpdater\GoogleUpdaterTask",
            r"C:\Program Files (x86)\Google\GoogleUpdater\GoogleUpdater.exe",
            "Google LLC",
        ),
        4,
        Some(5),
    ));
    assert!(!is_system_module_cells(
        &cells(
            r"\Microsoft\Windows\Diagnosis\UnexpectedCodepath",
            r"C:\Windows\system32\UCConfigTask.exe",
            "",
        ),
        4,
        Some(5),
    ));
    assert!(!is_system_module_cells(
        &cells(
            r"\Microsoft\Windows\Updater\SomeTask",
            r"C:\Windows\system32\Missing.exe",
            "",
        ),
        4,
        Some(5),
    ));
    assert!(is_system_module_cells(
        &cells(
            r"\MicrosoftEdgeUpdateTaskMachineUA",
            r"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe",
            "Microsoft Corporation",
        ),
        4,
        Some(5),
    ));
    assert!(is_system_module_cells(
        &cells(
            r"\Microsoft\Windows\WindowsUpdate\Scheduled Start",
            r"C:\Windows\System32\sc.exe start wuauserv",
            "Microsoft Corp.",
        ),
        4,
        Some(5),
    ));
}

#[test]
fn pending_table_selection_waits_for_its_row_to_appear() {
    struct Harness {
        app: crate::app::App,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app
                .table_pane(ui, "test-pending", "test-pending", false);
        }
    }
    let def = |rows: &[(&str, &str)]| crate::data::TableDef {
        cols: vec![crate::data::Col {
            t: "Name".into(),
            w: 200.0,
        }],
        rows: rows.iter().map(|(name, _)| vec![(*name).into()]).collect(),
        row_keys: rows.iter().map(|(_, key)| (*key).into()).collect(),
        ..Default::default()
    };
    let Ok(mut target) = cpui::Offscreen::new(400.0, 200.0, 1.0) else {
        return;
    };
    let mut app = crate::app::App::default();
    app.data.tables.insert(
        "test-pending".into(),
        std::sync::Arc::new(def(&[("alpha", "k-a")])),
    );
    app.table_selected.insert("test-pending".into(), Some(0));
    app.request_table_selection("test-pending", "k-b");
    let mut harness = Harness { app };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .pending_table_select
            .get("test-pending")
            .map(String::as_str),
        Some("k-b"),
        "a pending key whose row has not arrived yet must survive"
    );
    assert_eq!(
        harness
            .app
            .table_selected_key
            .get("test-pending")
            .map(String::as_str),
        Some("k-a"),
        "the old selection must not be replaced while the target row is missing"
    );

    harness.app.data.tables.insert(
        "test-pending".into(),
        std::sync::Arc::new(def(&[("alpha", "k-a"), ("beta", "k-b")])),
    );
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_selected_key
            .get("test-pending")
            .map(String::as_str),
        Some("k-b"),
        "the pending key selects its row once it appears"
    );
    assert!(
        !harness
            .app
            .pending_table_select
            .contains_key("test-pending")
    );
}

#[test]
fn pressing_a_row_updates_selected_index_with_the_selection_set() {
    struct Harness {
        app: crate::app::App,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.table_pane(ui, "test-press", "test-press", false);
        }
    }
    let Ok(mut target) = cpui::Offscreen::new(400.0, 200.0, 1.0) else {
        return;
    };
    let mut app = crate::app::App::default();
    let def = crate::data::TableDef {
        cols: vec![crate::data::Col {
            t: "Name".into(),
            w: 200.0,
        }],
        rows: vec![
            vec!["alpha".into()],
            vec!["beta".into()],
            vec!["gamma".into()],
        ],
        row_keys: vec!["k-a".into(), "k-b".into(), "k-c".into()],
        ..Default::default()
    };
    app.data
        .tables
        .insert("test-press".into(), std::sync::Arc::new(def));
    let mut harness = Harness { app };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    let rect = harness
        .app
        .table_responses
        .get("test-press")
        .expect("table response")
        .rect();
    let row_point = |index: usize| (rect.x + 80.0, rect.y + 24.0 + 23.0 * (index as f32 + 0.5));

    // Complete click on the first row.
    ctx.input.pointer = Some(row_point(0));
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = true;
    ctx.input.down = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = false;
    ctx.input.down = false;
    ctx.input.released = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.released = false;
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_selected_key
            .get("test-press")
            .map(String::as_str),
        Some("k-a")
    );

    // Press the second row, before releasing: background and text ownership must agree now.
    ctx.input.pointer = Some(row_point(1));
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = true;
    ctx.input.down = true;
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_selected
            .get("test-press")
            .copied()
            .flatten(),
        Some(1),
        "the pressed row becomes the primary selection immediately"
    );
    assert_eq!(
        harness
            .app
            .table_selected_key
            .get("test-press")
            .map(String::as_str),
        Some("k-b"),
        "the selected key moves with the CPUI selection set"
    );
    assert_eq!(
        harness
            .app
            .table_row_selection_keys
            .get("test-press")
            .map(|keys| keys.iter().map(String::as_str).collect::<Vec<_>>()),
        Some(vec!["k-b"]),
        "row background set and primary selection agree on the press frame"
    );

    ctx.input.pressed = false;
    ctx.input.down = false;
    ctx.input.released = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.released = false;
    ctx.frame(&mut target, &mut harness);
    assert_eq!(
        harness
            .app
            .table_selected_key
            .get("test-press")
            .map(String::as_str),
        Some("k-b")
    );
}

#[test]
fn header_right_click_opens_choose_columns_dialog_instead_of_table_menu() {
    struct Harness {
        app: crate::app::App,
        context_open: bool,
        chooser_open: bool,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            let def = self
                .app
                .data
                .tables
                .get("header-test")
                .unwrap()
                .as_ref()
                .clone();
            self.app.table_pane_def(ui, "table-header-test", &def, true);
            self.context_open = ui.context_menu_open();
            self.app.render_page_dialog(ui);
            self.chooser_open = self.app.page_dialogs.values().any(|slot| {
                matches!(
                    slot.dialog,
                    crate::ui::windows::PageDialog::ChooseColumns(_)
                )
            });
        }
    }
    let mut app = crate::app::App::default();
    let mut def = crate::data::TableDef {
        menu: Some("proc".into()),
        cols: vec![
            crate::data::Col {
                t: "Name".into(),
                w: 180.0,
            },
            crate::data::Col {
                t: "PID".into(),
                w: 80.0,
            },
        ],
        rows: vec![vec!["alpha".into(), "1".into()]],
        ..Default::default()
    };
    def.version = 1;
    app.data
        .tables
        .insert("header-test".into(), std::sync::Arc::new(def));
    let Ok(mut target) = cpui::Offscreen::new(800.0, 400.0, 1.0) else {
        return;
    };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    let mut harness = Harness {
        app,
        context_open: false,
        chooser_open: false,
    };
    ctx.input.pointer = None;
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    let rect = harness
        .app
        .table_responses
        .get("table-header-test")
        .expect("table response registered")
        .rect();
    let header_point = (rect.x + 30.0, rect.y + 8.0);
    ctx.input.pointer = Some(header_point);
    ctx.frame(&mut target, &mut harness);
    ctx.input.secondary = true;
    ctx.frame(&mut target, &mut harness);
    assert!(
        !harness.chooser_open,
        "header right click opens the header menu first"
    );
    assert!(
        !harness.context_open,
        "header right click must not open the table context menu"
    );
    ctx.input.secondary = false;
    ctx.input.pointer = Some((header_point.0 + 40.0, header_point.1 + 18.0));
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = true;
    ctx.input.down = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = false;
    ctx.input.down = false;
    ctx.input.released = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.released = false;
    ctx.frame(&mut target, &mut harness);
    assert!(
        harness.chooser_open,
        "choosing Select Columns from the header menu opens the dialog"
    );
}

#[test]
fn header_menu_hide_column_uses_the_clicked_header() {
    struct Harness {
        app: crate::app::App,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            let def = self
                .app
                .data
                .tables
                .get("header-hide-test")
                .unwrap()
                .as_ref()
                .clone();
            self.app
                .table_pane_def(ui, "table-header-hide", &def, false);
        }
    }
    let mut app = crate::app::App::default();
    let def = crate::data::TableDef {
        cols: vec![
            crate::data::Col {
                t: "Name".into(),
                w: 180.0,
            },
            crate::data::Col {
                t: "PID".into(),
                w: 80.0,
            },
        ],
        rows: vec![vec!["alpha".into(), "1".into()]],
        ..Default::default()
    };
    app.data
        .tables
        .insert("header-hide-test".into(), std::sync::Arc::new(def));
    let Ok(mut target) = cpui::Offscreen::new(800.0, 400.0, 1.0) else {
        return;
    };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    let mut harness = Harness { app };
    ctx.input.pointer = None;
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    let rect = harness
        .app
        .table_responses
        .get("table-header-hide")
        .expect("table response registered")
        .rect();
    let header_point = (rect.x + 225.0, rect.y + 8.0);
    ctx.input.pointer = Some(header_point);
    ctx.frame(&mut target, &mut harness);
    ctx.input.secondary = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.secondary = false;
    ctx.input.pointer = Some((header_point.0 + 40.0, header_point.1 + 48.0));
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = true;
    ctx.input.down = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = false;
    ctx.input.down = false;
    ctx.input.released = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.released = false;
    ctx.frame(&mut target, &mut harness);
    let config = &harness.app.table_columns["table-header-hide"];
    assert_eq!(config.order, vec!["c0"]);
    assert_eq!(config.hidden, vec!["c1"]);
}

#[test]
fn process_header_right_click_opens_process_column_chooser() {
    struct Harness {
        app: crate::app::App,
        chooser_open: bool,
    }
    impl cpui::App for Harness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            self.app.process_page(ui);
            self.app.render_page_dialog(ui);
            self.chooser_open = self.app.page_dialogs.values().any(|slot| {
                matches!(
                    slot.dialog,
                    crate::ui::windows::PageDialog::ChooseColumns(_)
                )
            });
        }
    }
    let mut target = match cpui::Offscreen::new(800.0, 500.0, 1.0) {
        Ok(t) => t,
        Err(_) => return,
    };
    let mut ctx = cpui::Context::new(cpui::Theme::light());
    let mut harness = Harness {
        app: crate::app::App::default(),
        chooser_open: false,
    };
    ctx.input.pointer = None;
    ctx.frame(&mut target, &mut harness);
    ctx.frame(&mut target, &mut harness);
    let rect = harness
        .app
        .table_responses
        .get("process")
        .expect("process table response registered")
        .rect();
    let header_point = (rect.x + 40.0, rect.y + 8.0);
    ctx.input.pointer = Some(header_point);
    ctx.frame(&mut target, &mut harness);
    ctx.input.secondary = true;
    ctx.frame(&mut target, &mut harness);
    assert!(!harness.chooser_open);
    ctx.input.secondary = false;
    ctx.input.pointer = Some((header_point.0 + 40.0, header_point.1 + 18.0));
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = true;
    ctx.input.down = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.pressed = false;
    ctx.input.down = false;
    ctx.input.released = true;
    ctx.frame(&mut target, &mut harness);
    ctx.input.released = false;
    ctx.frame(&mut target, &mut harness);
    assert!(harness.chooser_open);
}
