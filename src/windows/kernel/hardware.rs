//! 硬件信息采集：通过 WMI 查询 CPU、主板、内存、硬盘、网卡和显卡信息。
//! `wmi` crate 底层通过 COM IWbemServices 查询，不调用命令行或 PowerShell。

use crate::application::error::BackendError;
use crate::windows::kernel::wmi_util::variant_text;
use cpui::t;
use std::collections::HashMap;
use wmi::{Variant, WMIConnection};

fn query_objects(
    connection: &WMIConnection,
    query: &'static str,
    fields: &[&str],
) -> Result<Vec<Vec<(String, String)>>, BackendError> {
    let rows: Vec<HashMap<String, Variant>> =
        connection
            .raw_query(query)
            .map_err(|error| BackendError::Wmi {
                query,
                message: error.to_string(),
            })?;
    Ok(rows
        .into_iter()
        .map(|mut row| {
            fields
                .iter()
                .map(|field| {
                    let value = row
                        .remove(*field)
                        .map(|value| variant_text(&value))
                        .unwrap_or_default();
                    ((*field).to_owned(), value)
                })
                .collect()
        })
        .collect())
}

fn hardware_objects(
    query: &'static str,
    fields: &[&str],
) -> Result<Vec<Vec<(String, String)>>, BackendError> {
    let connection = WMIConnection::new()
        .map_err(|error| BackendError::other(format!("WMI connection failed: {error}")))?;
    query_objects(&connection, query, fields)
}

pub fn disk_info() -> Result<Vec<Vec<(String, String)>>, BackendError> {
    hardware_objects(
        "SELECT Model, InterfaceType, Size, SerialNumber, Partitions FROM Win32_DiskDrive",
        &[
            "Model",
            "InterfaceType",
            "Size",
            "SerialNumber",
            "Partitions",
        ],
    )
}

pub fn volume_info() -> Result<Vec<Vec<(String, String)>>, BackendError> {
    hardware_objects(
        "SELECT DeviceID, DriveType, FileSystem, Size, FreeSpace, VolumeName FROM Win32_LogicalDisk",
        &[
            "DeviceID",
            "DriveType",
            "FileSystem",
            "Size",
            "FreeSpace",
            "VolumeName",
        ],
    )
}

pub fn partition_info() -> Result<Vec<Vec<(String, String)>>, BackendError> {
    hardware_objects(
        "SELECT DeviceID, DiskIndex, PartitionType, Size, StartingOffset FROM Win32_DiskPartition",
        &[
            "DeviceID",
            "DiskIndex",
            "PartitionType",
            "Size",
            "StartingOffset",
        ],
    )
}

fn append_section(output: &mut String, title: &str, objects: &[Vec<(String, String)>]) {
    output.push_str(title);
    output.push('\n');
    output.push_str(&"-".repeat(65));
    output.push('\n');
    for (index, row) in objects.iter().enumerate() {
        for (key, value) in row {
            output.push_str(key);
            output.push_str(": ");
            output.push_str(value);
            output.push('\n');
        }
        if index + 1 < objects.len() {
            output.push('\n');
        }
    }
    output.push_str(&"-".repeat(65));
    output.push('\n');
}

pub fn hardware_info() -> Result<String, BackendError> {
    let connection = WMIConnection::new()
        .map_err(|error| BackendError::other(format!("WMI connection failed: {error}")))?;

    let cpus = query_objects(
        &connection,
        "SELECT Name, Manufacturer, MaxClockSpeed FROM Win32_Processor",
        &["Name", "Manufacturer", "MaxClockSpeed"],
    )?;
    let baseboards = query_objects(
        &connection,
        "SELECT Manufacturer, Product FROM Win32_BaseBoard",
        &["Manufacturer", "Product"],
    )?;
    let memory = query_objects(
        &connection,
        "SELECT Manufacturer, Speed, Capacity FROM Win32_PhysicalMemory",
        &["Manufacturer", "Speed", "Capacity"],
    )?;
    let disks = query_objects(
        &connection,
        "SELECT Model, InterfaceType, Size, SerialNumber FROM Win32_DiskDrive",
        &["Model", "InterfaceType", "Size", "SerialNumber"],
    )?;
    let adapters = query_objects(
        &connection,
        "SELECT Name, MACAddress FROM Win32_NetworkAdapter",
        &["Name", "MACAddress"],
    )?
    .into_iter()
    .filter(|row| {
        row.iter()
            .any(|(key, value)| key == "MACAddress" && !value.trim().is_empty())
    })
    .collect::<Vec<_>>();
    let videos = query_objects(
        &connection,
        "SELECT Name, AdapterRAM FROM Win32_VideoController",
        &["Name", "AdapterRAM"],
    )?;

    let sections = [
        (t!("hardware_cpu_info").to_string(), cpus),
        (t!("hardware_baseboard_info").to_string(), baseboards),
        (t!("hardware_memory_info").to_string(), memory),
        (t!("hardware_disk_info").to_string(), disks),
        (t!("hardware_network_info").to_string(), adapters),
        (t!("hardware_video_info").to_string(), videos),
    ];
    let mut output = String::new();
    for (index, (title, objects)) in sections.iter().enumerate() {
        if index > 0 {
            output.push('\n');
        }
        append_section(&mut output, title, objects);
    }
    Ok(output)
}
