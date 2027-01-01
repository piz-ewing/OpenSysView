//! Kernel table row aggregation shared by application and service collectors.

use crate::application::error::KernelError;
use crate::windows::kernel::driver_control::{KernelTable, with_driver};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KernelTableBackend {
    Driver,
    UserWfpFilters,
    UserSpi,
}

pub(crate) fn kernel_table_backend(table: KernelTable) -> KernelTableBackend {
    match table {
        KernelTable::WfpFilters => KernelTableBackend::UserWfpFilters,
        KernelTable::Spi => KernelTableBackend::UserSpi,
        _ => KernelTableBackend::Driver,
    }
}

pub(crate) fn kernel_table_rows(table: KernelTable) -> Result<Vec<Vec<String>>, KernelError> {
    if table == KernelTable::SystemHandles {
        return crate::windows::kernel::driver_control::query_system_handles_rows(
            0,
            0,
            crate::windows::kernel::driver_control::SYSTEM_HANDLES_TABLE_LIMIT,
        )
        .map(|(_, rows)| rows);
    }
    match kernel_table_backend(table) {
        KernelTableBackend::Driver => {
            with_driver(|driver| driver.get_kernel_table(table))
        }
        KernelTableBackend::UserWfpFilters => {
            crate::windows::network::wfp::filter_rows().map_err(KernelError::from)
        }
        KernelTableBackend::UserSpi => crate::windows::network::spi::rows()
            .map(|list| list.rows)
            .map_err(KernelError::from),
    }
}
