#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Exit,
    OpenSettings,
    OpenAbout,
    FeatureMap,
    ToggleInspector,
    ToolSearch,
    ToggleConsole,
    ToggleOntop,
    ToggleInvisible,
    LocateProcess,
    Refresh,
    ExpandAll,
    CollapseAll,
    Backward,
    Forward,
    Reset,
    Run,
    Open,
    Save,
    Export,
    Admin,
    Manuals,
    Donate,
    Subscribe,
    UpdateCheck,
    LangSystem,
    LangEn,
    LangZh,
    ThemePreset(u8),
    ThemeMode(u8),
    GoTab(usize),
}

impl Command {
    pub fn from_action(action: &str) -> Option<Self> {
        Some(match action {
            "exit" => Command::Exit,
            "openSettings" => Command::OpenSettings,
            "openAbout" => Command::OpenAbout,
            "featureMap" => Command::FeatureMap,
            "toggleInspector" => Command::ToggleInspector,
            "toolSearch" => Command::ToolSearch,
            "toggleConsole" => Command::ToggleConsole,
            "toggleOntop" => Command::ToggleOntop,
            "toggleInvisible" | "runInvisible" => Command::ToggleInvisible,
            "locateProcess" => Command::LocateProcess,
            "refresh" => Command::Refresh,
            "expandAll" => Command::ExpandAll,
            "collapseAll" => Command::CollapseAll,
            "backward" => Command::Backward,
            "forward" => Command::Forward,
            "reset" => Command::Reset,
            "run" => Command::Run,
            "open" => Command::Open,
            "save" => Command::Save,
            "export" => Command::Export,
            "admin" => Command::Admin,
            "manuals" => Command::Manuals,
            "donate" => Command::Donate,
            "subscribe" => Command::Subscribe,
            "updateCheck" => Command::UpdateCheck,
            "lang:system" | "lang:auto" => Command::LangSystem,
            "lang:en" => Command::LangEn,
            "lang:zh" => Command::LangZh,
            "theme:coldmoon" => Command::ThemePreset(0),
            "theme:utility" => Command::ThemePreset(1),
            "theme:classic" => Command::ThemePreset(2),
            "theme:geek" => Command::ThemePreset(3),
            "theme:christmas" => Command::ThemePreset(4),
            "theme:china_red" => Command::ThemePreset(5),
            "theme_mode:system" => Command::ThemeMode(0),
            "theme_mode:light" => Command::ThemeMode(1),
            "theme_mode:dark" => Command::ThemeMode(2),
            "" => return None,
            other => {
                if let Some(tab) = other.strip_prefix("tab:") {
                    match tab {
                        "coderkit" => Command::GoTab(2),
                        "scanner" => Command::GoTab(3),
                        "utilities" => Command::GoTab(4),
                        "reverse" => Command::GoTab(5),
                        _ => return None,
                    }
                } else {
                    return None;
                }
            }
        })
    }
}
