#![allow(dead_code)]
//! Column schemas shared by kernel table producers, UI adapters and tests.
//!
//! Row producers and UI consumers must agree on column positions. Keeping the
//! indices and header labels in one place lets tests verify them against
//! `assets/data/tables.json`, so a reordered table fails loudly instead of
//! silently reading the wrong field.

pub mod notify_callbacks {
    pub const ENTRY: usize = 0;
    pub const KIND: usize = 1;
    pub const PATH: usize = 2;
    pub const COMPANY: usize = 3;
    pub const VERSION: usize = 4;
    pub const EXTRA: usize = 5;
    pub const DESCRIPTION: usize = 6;
    pub const SYMBOL: usize = 7;
    pub const HEADERS: &[&str] = &[
        "回调入口",
        "类型",
        "路径",
        "公司",
        "版本",
        "Callback Extra",
        "描述",
        "符号",
    ];
}

pub mod notify_timers {
    pub const ENTRY: usize = 0;
    pub const KIND: usize = 1;
    pub const PERIOD: usize = 2;
    pub const STATUS: usize = 3;
    pub const DRIVER_PATH: usize = 4;
    pub const DPC_OBJECT: usize = 5;
    pub const TIMER_OBJECT: usize = 6;
    pub const COMPANY: usize = 7;
    pub const DESCRIPTION: usize = 8;
    pub const SYMBOL: usize = 9;
    pub const HEADERS: &[&str] = &[
        "回调入口",
        "类型",
        "周期",
        "状态",
        "驱动路径",
        "DPC对象",
        "定时器对象",
        "公司",
        "描述",
        "符号",
    ];
}

pub mod notify_filters {
    pub const OBJECT_NAME: usize = 0;
    pub const KIND: usize = 1;
    pub const DRIVER_PATH: usize = 2;
    pub const DRIVER_OBJECT: usize = 3;
    pub const HEADERS: &[&str] = &[
        "对象名",
        "类型",
        "驱动路径",
        "驱动对象",
        "设备名",
        "设备对象",
        "HostDriverName",
        "HostDriverObject",
    ];
}

pub mod notify_minifilters {
    pub const NAME: usize = 0;
    pub const ENTRY: usize = 1;
    pub const DRIVER_PATH: usize = 2;
    pub const COMPANY: usize = 3;
    pub const DESCRIPTION: usize = 4;
    pub const FILTER_OBJECT: usize = 5;
    pub const ALTITUDE: usize = 6;
    pub const HEADERS: &[&str] = &[
        "名称",
        "回调入口",
        "驱动路径",
        "公司",
        "描述",
        "FLT_FILTER",
        "Altitude",
    ];
}

pub mod object_callbacks {
    pub const OBJECT_TYPE: usize = 0;
    pub const OPERATION: usize = 1;
    pub const STATUS: usize = 2;
    pub const PRE_OPERATION: usize = 3;
    pub const POST_OPERATION: usize = 4;
    pub const REGISTRATION: usize = 5;
    pub const ENTRY: usize = 6;
    pub const ALTITUDE: usize = 7;
    pub const CONTEXT: usize = 8;
    pub const PATH: usize = 9;
    pub const COMPANY: usize = 10;
    pub const DESCRIPTION: usize = 11;
    pub const HEADERS: &[&str] = &[
        "对象类型",
        "操作",
        "状态",
        "PreOperation",
        "PostOperation",
        "Registration",
        "Entry",
        "Altitude",
        "Context",
        "路径",
        "公司",
        "描述",
    ];
}

pub mod hotkeys {
    pub const NAME: usize = 0;
    pub const PID: usize = 1;
    pub const TID: usize = 2;
    pub const HOTKEY: usize = 3;
    pub const PATH: usize = 4;
    pub const DESCRIPTION: usize = 5;
    pub const OBJECT_ADDRESS: usize = 6;
    pub const HOTKEY_ID: usize = 7;
    pub const HANDLE: usize = 8;
    pub const TITLE: usize = 9;
    pub const CLASS: usize = 10;
    pub const HEADERS: &[&str] = &[
        "名称", "进程ID", "线程ID", "热键", "路径", "描述", "热键对象地址", "热键ID", "句柄",
        "标题", "类名",
    ];
}

pub mod wfp_callouts {
    pub const CALLOUT_ID: usize = 0;
    pub const CALLOUT_OBJECT: usize = 1;
    pub const CLASSIFY: usize = 2;
    pub const NOTIFY: usize = 3;
    pub const FLOW_DELETE: usize = 4;
    pub const DRIVER_PATH: usize = 5;
    pub const COMPANY: usize = 6;
    pub const DESCRIPTION: usize = 7;
    pub const SYMBOL: usize = 8;
    pub const STATUS: usize = 9;
    pub const HEADERS: &[&str] = &[
        "CalloutId",
        "CalloutObject",
        "Classify",
        "Notify",
        "FlowDelete",
        "驱动路径",
        "公司",
        "描述",
        "符号",
        "状态",
    ];
}

pub mod ndis {
    pub const BLOCK_TYPE: usize = 0;
    pub const BLOCK_ADDRESS: usize = 1;
    pub const NEXT_BLOCK: usize = 2;
    pub const RELATED_BLOCK_OBJECT: usize = 3;
    pub const DRIVER_PATH: usize = 4;
    pub const STATUS: usize = 5;
    pub const INTERFACE_INDEX: usize = 6;
    pub const NAME: usize = 7;
    pub const SYMBOL: usize = 8;
    pub const BYPASS: usize = 9;
    pub const HEADERS: &[&str] = &[
        "类型",
        "Block 地址",
        "下一个 Block",
        "关联 Block/对象",
        "驱动路径",
        "状态",
        "接口索引",
        "名称",
        "符号",
        "绕过",
    ];
}

pub mod net_dispatch {
    pub const FUNCTION_CODE: usize = 0;
    pub const ADDRESS: usize = 1;
    pub const DRIVER_PATH: usize = 2;
    pub const ADDRESS_REFERENCE: usize = 3;
    pub const COMPANY: usize = 4;
    pub const DESCRIPTION: usize = 5;
    pub const SYMBOL: usize = 6;
    pub const HEADERS: &[&str] = &[
        "FunctionCode",
        "Address",
        "驱动路径",
        "AddressReference",
        "公司",
        "描述",
        "符号",
    ];
}

pub mod gui_message_hooks {
    pub const HANDLE: usize = 0;
    pub const KIND: usize = 1;
    pub const FLAG: usize = 2;
    pub const ADDRESS: usize = 3;
    pub const MODULE: usize = 4;
    pub const PID: usize = 5;
    pub const THREAD_ID: usize = 6;
    pub const PROCESS: usize = 7;
    pub const HEADERS: &[&str] = &[
        "句柄", "类型", "Flag", "函数地址", "模块名", "PID", "线程ID", "进程",
    ];
}

pub mod gui_event_hooks {
    pub const HANDLE: usize = 0;
    pub const EVENT_MIN: usize = 1;
    pub const EVENT_MAX: usize = 2;
    pub const FLAG: usize = 3;
    pub const ADDRESS: usize = 4;
    pub const MODULE: usize = 5;
    pub const PID: usize = 6;
    pub const THREAD_ID: usize = 7;
    pub const PROCESS: usize = 8;
    pub const HEADERS: &[&str] = &[
        "句柄", "EventMin", "EventMax", "Flag", "函数地址", "模块名", "PID", "线程ID",
        "进程",
    ];
}

pub mod gui_window_timers {
    pub const TIMER_OBJECT: usize = 0;
    pub const INTERVAL: usize = 1;
    pub const FLAG: usize = 2;
    pub const ADDRESS: usize = 3;
    pub const MODULE: usize = 4;
    pub const PID: usize = 5;
    pub const THREAD_ID: usize = 6;
    pub const PATH: usize = 7;
    pub const HEADERS: &[&str] = &[
        "定时器对象",
        "间隔时间",
        "Flag",
        "函数地址",
        "模块名",
        "PID",
        "线程ID",
        "路径",
    ];
}

const DEBUG_CALLBACK_HEADERS: &[&str] = &[
    "回调入口",
    "类型",
    "路径",
    "Callback Extra",
    "公司",
    "描述",
];

pub mod gui_handles {
    pub const HANDLE: usize = 0;
    pub const KIND: usize = 1;
    pub const FLAG: usize = 2;
    pub const OBJECT: usize = 3;
    pub const PID: usize = 4;
    pub const THREAD_ID: usize = 5;
    pub const PROCESS: usize = 6;
    pub const HEADERS: &[&str] = &["句柄", "类型", "Flag", "对象", "PID", "线程ID", "进程"];
}

pub mod kernel_handles {
    pub const PID: usize = 0;
    pub const PROCESS: usize = 1;
    pub const HANDLE: usize = 2;
    pub const KIND: usize = 3;
    pub const ACCESS: usize = 4;
    pub const ATTRIBUTES: usize = 5;
    pub const OBJECT: usize = 6;
    pub const HEADERS: &[&str] = &["PID", "进程", "句柄", "类型", "访问权", "属性", "对象地址"];
}

pub mod object_info_methods {
    pub const METHOD: usize = 0;
    pub const ADDRESS: usize = 1;
    pub const DRIVER_PATH: usize = 2;
    pub const COMPANY: usize = 3;
    pub const DESCRIPTION: usize = 4;
    pub const HEADERS: &[&str] = &["方法", "地址", "驱动路径", "公司", "描述"];
}

pub mod drv_dispatch {
    pub const FUNCTION_CODE: usize = 0;
    pub const ADDRESS: usize = 1;
    pub const DRIVER_PATH: usize = 2;
    pub const ADDRESS_REFERENCE: usize = 3;
    pub const COMPANY: usize = 4;
    pub const DESCRIPTION: usize = 5;
    pub const HEADERS: &[&str] = &[
        "FunctionCode",
        "地址",
        "驱动路径",
        "AddressReference",
        "公司",
        "描述",
    ];
}

pub mod minifilter_operations {
    pub const NAME: usize = 0;
    pub const OPERATION: usize = 1;
    pub const PRE_OPERATION: usize = 2;
    pub const POST_OPERATION: usize = 3;
    pub const DRIVER_PATH: usize = 4;
    pub const COMPANY: usize = 5;
    pub const DESCRIPTION: usize = 6;
    pub const FILTER_OBJECT: usize = 7;
    pub const HEADERS: &[&str] = &[
        "名称",
        "操作",
        "PreOperation",
        "PostOperation",
        "驱动路径",
        "公司",
        "描述",
        "FLT_FILTER",
    ];
}

pub mod ssdt {
    pub const INDEX: usize = 0;
    pub const HEX: usize = 1;
    pub const NAME: usize = 2;
    pub const ADDRESS: usize = 3;
    pub const PATH: usize = 4;
    pub const COMPANY: usize = 5;
    pub const DESCRIPTION: usize = 6;
    pub const HEADERS: &[&str] = &["索引", "十六进制", "名称", "地址", "路径", "公司", "描述"];
}

pub mod idt {
    pub const CPU: usize = 0;
    pub const ID: usize = 1;
    pub const NAME: usize = 2;
    pub const SELECTOR: usize = 3;
    pub const DPL: usize = 4;
    pub const ADDRESS: usize = 5;
    pub const PATH: usize = 6;
    pub const COMPANY: usize = 7;
    pub const DESCRIPTION: usize = 8;
    pub const HEADERS: &[&str] = &[
        "CPU", "ID", "名称", "SEL", "DPL", "地址", "路径", "公司", "描述",
    ];
}

pub mod notify_workers {
    pub const THREAD_OBJECT: usize = 0;
    pub const THREAD_ID: usize = 1;
    pub const PRIORITY: usize = 2;
    pub const CONTEXT_SWITCHES: usize = 3;
    pub const STATUS: usize = 4;
    pub const ADDRESS: usize = 5;
    pub const DRIVER_PATH: usize = 6;
    pub const COMPANY: usize = 7;
    pub const DESCRIPTION: usize = 8;
    pub const SYMBOL: usize = 9;
    pub const HEADERS: &[&str] = &[
        "线程对象",
        "线程ID",
        "优先级",
        "切换次数",
        "状态",
        "地址",
        "驱动路径",
        "公司",
        "描述",
        "符号",
    ];
}

pub mod debug_callbacks {
    pub const ENTRY: usize = 0;
    pub const KIND: usize = 1;
    pub const PATH: usize = 2;
    pub const EXTRA: usize = 3;
    pub const COMPANY: usize = 4;
    pub const DESCRIPTION: usize = 5;
    pub const HEADERS: &[&str] = super::DEBUG_CALLBACK_HEADERS;
}

pub mod debug_exceptions {
    pub const ENTRY: usize = 0;
    pub const KIND: usize = 1;
    pub const PATH: usize = 2;
    pub const EXTRA: usize = 3;
    pub const COMPANY: usize = 4;
    pub const DESCRIPTION: usize = 5;
    pub const HEADERS: &[&str] = super::DEBUG_CALLBACK_HEADERS;
}

#[cfg(test)]
mod tests {
    fn headers_of(table_name: &str) -> Vec<String> {
        let tables: serde_json::Value =
            serde_json::from_str(include_str!("../../assets/data/tables.json")).unwrap();
        tables[table_name]["cols"]
            .as_array()
            .unwrap_or_else(|| panic!("table {table_name} has no columns"))
            .iter()
            .map(|col| col["t"].as_str().unwrap_or_default().to_owned())
            .collect()
    }

    fn assert_headers(table_name: &str, expected: &[&str]) {
        assert_eq!(headers_of(table_name), expected, "{table_name} layout drifted");
    }

    #[test]
    fn shared_schemas_match_table_configuration() {
        assert_headers("notifyCallbacks", super::notify_callbacks::HEADERS);
        assert_headers("notifyTimers", super::notify_timers::HEADERS);
        assert_headers("notifyFilters", super::notify_filters::HEADERS);
        assert_headers("notifyMinifilters", super::notify_minifilters::HEADERS);
        assert_headers("objectCallbacks", super::object_callbacks::HEADERS);
        assert_headers("hotkeys", super::hotkeys::HEADERS);
        assert_headers("wfpCallouts", super::wfp_callouts::HEADERS);
        assert_headers("ndis", super::ndis::HEADERS);
        for table in ["afd", "tdx", "nsiproxy", "tcpip"] {
            assert_headers(table, super::net_dispatch::HEADERS);
        }
        assert_headers("guiMsgHook", super::gui_message_hooks::HEADERS);
        assert_headers("guiEvtHook", super::gui_event_hooks::HEADERS);
        assert_headers("guiWndTimer", super::gui_window_timers::HEADERS);
        assert_headers("kdebugCallbacks", super::debug_callbacks::HEADERS);
        assert_headers("kdebugExceptions", super::debug_exceptions::HEADERS);
        assert_headers(
            "minifilterOps",
            super::minifilter_operations::HEADERS,
        );
        assert_headers("ssdt", super::ssdt::HEADERS);
        assert_headers("shadowSsdt", super::ssdt::HEADERS);
        assert_headers("idt", super::idt::HEADERS);
        assert_headers("notifyWorkers", super::notify_workers::HEADERS);
        assert_headers("guiHandles", super::gui_handles::HEADERS);
        assert_headers("kernelHandles", super::kernel_handles::HEADERS);
        assert_headers("objInfoMethods", super::object_info_methods::HEADERS);
        assert_headers("drvDispatch", super::drv_dispatch::HEADERS);
    }

    #[test]
    fn schema_indices_point_at_unique_columns() {
        let ndis = super::ndis::HEADERS.len();
        let indices = [
            super::ndis::BLOCK_TYPE,
            super::ndis::BLOCK_ADDRESS,
            super::ndis::NEXT_BLOCK,
            super::ndis::RELATED_BLOCK_OBJECT,
            super::ndis::DRIVER_PATH,
            super::ndis::STATUS,
            super::ndis::INTERFACE_INDEX,
            super::ndis::NAME,
        ];
        assert!(indices.iter().all(|index| *index < ndis));
        assert_eq!(
            indices,
            [0, 1, 2, 3, 4, 5, 6, 7],
            "NDIS property fields must follow table column order"
        );
    }
}
