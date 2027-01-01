use crate::domain::common::parse_hex_color_u32;
use crate::services::config::SettingsState;
use cpui::Color;
use serde::Deserialize;
use std::sync::OnceLock;

#[derive(Clone, Debug, Deserialize)]
pub struct ThemeSource {
    background: String,
    foreground: String,
    palette: [String; 16],
}

#[derive(Clone, Debug, Deserialize)]
#[allow(dead_code)]
pub struct SystemColorPreset {
    pub key: String,
    pub name: String,
    pub license: String,
    pub light_source: String,
    pub dark_source: String,
    light: ThemeSource,
    dark: ThemeSource,
}

#[derive(Deserialize)]
struct PresetFile {
    preset: Vec<SystemColorPreset>,
}

pub fn presets() -> &'static [SystemColorPreset] {
    static PRESETS: OnceLock<Vec<SystemColorPreset>> = OnceLock::new();
    PRESETS.get_or_init(|| {
        match toml::from_str::<PresetFile>(include_str!(
            "../../../assets/data/system_color_presets.toml"
        )) {
            Ok(file) => file.preset,
            Err(error) => {
                log::error!("Invalid embedded system color presets: {error}");
                Vec::new()
            }
        }
    })
}

pub fn resolve_system_palette(settings: &SettingsState, dark: bool) -> [Color; 15] {
    let key = settings.system_color_preset.trim().to_ascii_lowercase();
    match key.as_str() {
        "" | "default" => default_palette(dark),
        "custom" => custom_palette(settings, dark),
        named => presets()
            .iter()
            .find(|preset| preset.key.eq_ignore_ascii_case(named))
            .map_or_else(|| default_palette(dark), |p| preset_palette(p, dark)),
    }
}

fn default_palette(dark: bool) -> [Color; 15] {
    let defaults = crate::services::defaults::load();
    let values = if dark {
        &defaults.appearance.system_colors_dark
    } else {
        &defaults.appearance.system_colors_light
    };
    std::array::from_fn(|index| parse_hex(&values[index]).unwrap_or(Color::hex(0xffffff)))
}

fn preset_palette(preset: &SystemColorPreset, dark: bool) -> [Color; 15] {
    let source = if dark { &preset.dark } else { &preset.light };
    let background = parse_hex(&source.background).unwrap_or(Color::hex(0xffffff));
    let foreground = parse_hex(&source.foreground).unwrap_or(Color::hex(0x000000));
    let palette: [Color; 16] =
        std::array::from_fn(|index| parse_hex(&source.palette[index]).unwrap_or(background));
    let row = row_ratio(dark);
    let low = if dark { 0.16 } else { 0.10 };
    let mid = if dark { 0.40 } else { 0.24 };
    [
        readable_row(background, palette[1], foreground, row),
        readable_row(background, palette[2], foreground, row),
        readable_row(background, palette[6], foreground, row),
        readable_row(background, palette[4], foreground, row),
        readable_row(background, palette[3], foreground, row),
        readable_row(background, palette[8], foreground, low),
        readable_row(background, palette[8], foreground, mid),
        readable_row(background, palette[8], foreground, low),
        readable_row(background, palette[5], foreground, row),
        opaque(background),
        readable_text(palette[4], foreground, background),
        readable_text(palette[8], foreground, background),
        readable_text(palette[5], foreground, background),
        readable_text(palette[3], foreground, background),
        readable_text(mix(palette[6], palette[8], 0.5), foreground, background),
    ]
}

fn custom_palette(settings: &SettingsState, dark: bool) -> [Color; 15] {
    let defaults = crate::services::defaults::load();
    let (saved, fallback) = if dark {
        (
            &settings.system_colors_dark,
            &defaults.appearance.system_colors_dark,
        )
    } else {
        (
            &settings.system_colors_light,
            &defaults.appearance.system_colors_light,
        )
    };
    std::array::from_fn(|index| {
        saved
            .get(index)
            .and_then(|value| parse_hex(value))
            .or_else(|| parse_hex(&fallback[index]))
            .unwrap_or(Color::hex(0xffffff))
    })
}

fn row_ratio(dark: bool) -> f32 {
    if dark { 0.34 } else { 0.20 }
}

fn parse_hex(value: &str) -> Option<Color> {
    parse_hex_color_u32(value).map(Color::hex)
}

fn opaque(color: Color) -> Color {
    color.alpha(1.0)
}

fn mix(base: Color, other: Color, ratio: f32) -> Color {
    let ratio = ratio.clamp(0.0, 1.0);
    let channel = |a: f32, b: f32| a + (b - a) * ratio;
    Color {
        r: channel(base.r, other.r),
        g: channel(base.g, other.g),
        b: channel(base.b, other.b),
        a: 1.0,
    }
}

fn luminance(color: Color) -> f32 {
    let linear = |value: f32| {
        if value <= 0.04045 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * linear(color.r) + 0.7152 * linear(color.g) + 0.0722 * linear(color.b)
}

fn contrast(first: Color, second: Color) -> f32 {
    let a = luminance(first);
    let b = luminance(second);
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

fn readable_row(base: Color, source: Color, foreground: Color, nominal: f32) -> Color {
    let base = opaque(base);
    let source = opaque(source);
    let foreground = opaque(foreground);
    if contrast(base, foreground) < 4.5 {
        return mix(base, source, nominal);
    }
    let mut ratio = nominal;
    for _ in 0..12 {
        let color = mix(base, source, ratio);
        if contrast(color, foreground) >= 4.5 {
            return color;
        }
        ratio *= 0.75;
    }
    base
}

fn readable_text(color: Color, foreground: Color, background: Color) -> Color {
    let color = opaque(color);
    let foreground = opaque(foreground);
    let background = opaque(background);
    if contrast(color, background) >= 4.5 {
        return color;
    }
    if contrast(foreground, background) < 4.5 {
        return color;
    }
    for step in 1..=20 {
        let candidate = mix(color, foreground, step as f32 / 20.0);
        if contrast(candidate, background) >= 4.5 {
            return candidate;
        }
    }
    foreground
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_settings() -> SettingsState {
        SettingsState::default()
    }

    #[test]
    fn embedded_presets_are_complete_and_unique() {
        let presets = presets();
        assert_eq!(presets.len(), 15);
        let mut keys = std::collections::HashSet::new();
        let mut names = std::collections::HashSet::new();
        for preset in presets {
            assert!(
                keys.insert(preset.key.as_str()),
                "duplicate key {}",
                preset.key
            );
            assert!(
                names.insert(preset.name.as_str()),
                "duplicate name {}",
                preset.name
            );
            assert!(!preset.license.trim().is_empty());
            assert!(!preset.light_source.trim().is_empty());
            assert!(!preset.dark_source.trim().is_empty());
            for source in [&preset.light, &preset.dark] {
                assert!(parse_hex(&source.background).is_some(), "{}", preset.key);
                assert!(parse_hex(&source.foreground).is_some(), "{}", preset.key);
                for value in &source.palette {
                    assert!(
                        parse_hex(value).is_some(),
                        "{} has invalid palette {value}",
                        preset.key
                    );
                }
            }
        }
    }

    #[test]
    fn default_palette_is_stable_across_themes_and_overrides() {
        let mut settings = base_settings();
        settings.system_color_preset = "default".into();
        let light = resolve_system_palette(&settings, false);
        let dark = resolve_system_palette(&settings, true);
        for preset in [
            super::super::PRESET_COLD_MOON,
            super::super::PRESET_UTILITY,
            super::super::PRESET_CLASSIC,
            super::super::PRESET_GEEK,
            super::super::PRESET_CHRISTMAS,
            super::super::PRESET_CHINA_RED,
            super::super::PRESET_NEW_YEAR,
            super::super::PRESET_GRAFFITI,
        ] {
            settings.theme_style = preset as usize;
            settings.theme_accent_light = "#FF00AA".into();
            settings.theme_accent_dark = "#00AAFF".into();
            assert_eq!(resolve_system_palette(&settings, false), light);
            assert_eq!(resolve_system_palette(&settings, true), dark);
        }
    }

    #[test]
    fn named_presets_follow_dark_mode_only() {
        let mut settings = base_settings();
        settings.system_color_preset = "catppuccin".into();
        let light = resolve_system_palette(&settings, false);
        let dark = resolve_system_palette(&settings, true);
        assert_ne!(light, dark);
        settings.theme_style = super::super::PRESET_CHINA_RED as usize;
        settings.theme_accent_dark = "#00FF00".into();
        assert_eq!(resolve_system_palette(&settings, false), light);
        assert_eq!(resolve_system_palette(&settings, true), dark);
    }

    #[test]
    fn custom_and_unknown_presets_fall_back_correctly() {
        let mut settings = base_settings();
        settings.system_color_preset = "custom".into();
        settings.system_colors_light[0] = "#123456".into();
        let custom = resolve_system_palette(&settings, false);
        let byte = |value: f32| (value.clamp(0.0, 1.0) * 255.0).round() as u32;
        assert_eq!(
            format!(
                "#{:02X}{:02X}{:02X}",
                byte(custom[0].r),
                byte(custom[0].g),
                byte(custom[0].b)
            ),
            "#123456"
        );
        settings.system_color_preset = "unknown-preset".into();
        settings.theme_style = super::super::PRESET_CLASSIC as usize;
        let fallback = resolve_system_palette(&settings, false);
        settings.system_color_preset = "default".into();
        assert_eq!(fallback, resolve_system_palette(&settings, false));
    }

    #[test]
    fn default_palette_keeps_legacy_values() {
        let settings = base_settings();
        let defaults = crate::services::defaults::load();
        for (dark, expected) in [
            (false, defaults.appearance.system_colors_light.as_slice()),
            (true, defaults.appearance.system_colors_dark.as_slice()),
        ] {
            let resolved = resolve_system_palette(&settings, dark);
            for (index, color) in resolved.iter().enumerate() {
                let expected = parse_hex(&expected[index]).unwrap();
                assert!((color.r - expected.r).abs() < 0.001, "slot {index}");
                assert!((color.g - expected.g).abs() < 0.001, "slot {index}");
                assert!((color.b - expected.b).abs() < 0.001, "slot {index}");
            }
        }
    }

    #[test]
    fn every_preset_has_readable_text_slots() {
        for preset in presets() {
            for dark in [false, true] {
                let colors = preset_palette(preset, dark);
                let source = if dark { &preset.dark } else { &preset.light };
                let background = parse_hex(&source.background).unwrap();
                let foreground = parse_hex(&source.foreground).unwrap();
                if contrast(background, foreground) < 4.5 {
                    continue;
                }
                for color in &colors[10..15] {
                    assert!(
                        contrast(*color, background) >= 4.49,
                        "preset {} dark={dark} text contrast too low",
                        preset.key
                    );
                }
            }
        }
    }
}
