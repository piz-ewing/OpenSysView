//! WMI VARIANT 文本转换共用函数。

use wmi::Variant;

pub(crate) fn variant_text(value: &Variant) -> String {
    match value {
        Variant::Empty | Variant::Null => String::new(),
        Variant::String(text) => text.clone(),
        Variant::Bool(value) => value.to_string(),
        Variant::I1(value) => value.to_string(),
        Variant::I2(value) => value.to_string(),
        Variant::I4(value) => value.to_string(),
        Variant::I8(value) => value.to_string(),
        Variant::UI1(value) => value.to_string(),
        Variant::UI2(value) => value.to_string(),
        Variant::UI4(value) => value.to_string(),
        Variant::UI8(value) => value.to_string(),
        Variant::R4(value) => value.to_string(),
        Variant::R8(value) => value.to_string(),
        Variant::Array(values) => values
            .iter()
            .map(variant_text)
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        _ => String::new(),
    }
}
