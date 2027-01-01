//! 动作参数预检查层。
//!
//! 只做必需字段、地址、PID 等输入参数的语法/结构校验，避免在缺少必要参数时
//! 打开窗口或发起 IOCTL；权限、对象是否存在等判断仍由真实 API / DriverControl 返回。
//! 调试模式下调用方会绕过这些预检查，将原始参数交给目标方法测试接线。

use crate::application::error::ValidationError;
use crate::domain::common::parse_hex_u64;

pub struct ActionParams<'a> {
    cells: &'a [String],
}

impl<'a> ActionParams<'a> {
    pub fn new(cells: &'a [String]) -> Self {
        Self { cells }
    }

    pub fn cell(&self, column: usize) -> &'a str {
        self.cells
            .get(column)
            .map(|value| value.trim())
            .unwrap_or("")
    }

    pub fn require_any(&self) -> Result<(), ValidationError> {
        let has_value = self.cells.iter().any(|value| {
            let value = value.trim();
            !value.is_empty() && value != "-"
        });
        if has_value {
            Ok(())
        } else {
            Err(ValidationError::NoSelection)
        }
    }

    pub fn require_text(
        &self,
        column: usize,
        field: &'static str,
    ) -> Result<String, ValidationError> {
        let value = self.cell(column);
        if value.is_empty() || value == "-" {
            Err(ValidationError::InvalidField {
                field,
                reason: format!("缺少{field}"),
            })
        } else {
            Ok(value.to_owned())
        }
    }

    pub fn optional_address(&self, column: usize) -> Option<u64> {
        parse_hex_u64(self.cell(column)).filter(|value| *value != 0)
    }

    pub fn require_address(
        &self,
        column: usize,
        field: &'static str,
    ) -> Result<u64, ValidationError> {
        let text = self.cell(column);
        let address = parse_hex_u64(text).ok_or(ValidationError::InvalidAddress)?;
        require_address_value(Some(address), field)
    }

    pub fn require_pid(&self, column: usize, _field: &str) -> Result<u32, ValidationError> {
        self.cell(column)
            .parse::<u32>()
            .ok()
            .filter(|pid| *pid != 0)
            .ok_or(ValidationError::InvalidPid)
    }
}

/// 不依赖当前行数据的全局/开关类右键动作；这些动作在空列表上也应允许执行。
pub fn action_independent_of_row(label: &str) -> bool {
    matches!(
        label,
        "刷新"
            | "Refresh"
            | "刷新DNS"
            | "搜索模块/句柄"
            | "选择进程(PID)"
            | "不显示系统模块"
            | "不显示系统进程"
            | "暴力搜索进程ID"
            | "隐藏无名称"
            | "隐藏未提交内存"
            | "隐藏不可执行内存"
            | "隐藏非模块内存"
            | "动态刷新（1秒）"
            | "全部展开"
            | "新建文件夹"
            | "新建"
            | "仅显示全局钩子"
            | "添加原子"
            | "添加目录"
            | "添加路由"
            | "添加规则"
            | "排除所有固定磁盘"
            | "备份所有SPI"
            | "恢复所有SPI"
            | "转储PE"
            | "清除全部WFP网络阻断"
            | "清空所有挂起操作"
            | "导入日志"
            | "导出日志"
            | "校验所有签名"
            | "加载符号"
            | "Load Symbols"
    )
}

pub fn require_address_value(
    address: Option<u64>,
    field: &'static str,
) -> Result<u64, ValidationError> {
    match address {
        Some(value) if value != 0 => Ok(value),
        Some(_) => Err(ValidationError::OutOfRange { field }),
        None => Err(ValidationError::InvalidField {
            field,
            reason: format!("缺少{field}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::action_independent_of_row;

    #[test]
    fn verify_all_signatures_does_not_require_a_selected_row() {
        assert!(action_independent_of_row("校验所有签名"));
        assert!(!action_independent_of_row("校验签名"));
    }

    #[test]
    fn load_symbols_does_not_require_a_selected_row() {
        assert!(action_independent_of_row("加载符号"));
        assert!(action_independent_of_row("Load Symbols"));
    }
}
