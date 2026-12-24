//! 内存/模块 PE 的最小结构解析：统一 DOS/PE 头、可选头与节表边界检查。
//! 文件 PE 的完整解析继续使用 `goblin`，这里只服务远程内存和轻量文件元数据读取。

#[derive(Clone, Debug)]
pub(crate) struct PeHeader {
    pub machine: u16,
    pub timestamp: u32,
    pub section_count: u16,
    pub optional_size: u16,
}

#[derive(Clone, Debug)]
pub(crate) struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_pointer: u32,
}

impl PeSection {
    pub(crate) fn span(&self) -> u64 {
        u64::from(self.virtual_size.max(self.raw_size))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PeOptional {
    pub magic: u16,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub file_alignment: u32,
    pub image_base: u64,
    pub data_directory_start: usize,
}

pub(crate) fn pe_offset(dos: &[u8]) -> Option<u32> {
    if dos.len() < 0x40 || &dos[..2] != b"MZ" {
        return None;
    }
    Some(u32::from_le_bytes([
        dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f],
    ]))
}

pub(crate) fn parse_pe_header(header: &[u8]) -> Option<PeHeader> {
    if header.len() < 24 || &header[..4] != b"PE\0\0" {
        return None;
    }
    Some(PeHeader {
        machine: u16::from_le_bytes([header[4], header[5]]),
        timestamp: u32::from_le_bytes([header[8], header[9], header[10], header[11]]),
        section_count: u16::from_le_bytes([header[6], header[7]]),
        optional_size: u16::from_le_bytes([header[20], header[21]]),
    })
}

pub(crate) fn parse_sections(table: &[u8], count: usize) -> Vec<PeSection> {
    let mut sections = Vec::with_capacity(count.min(table.len() / 40));
    for index in 0..count {
        let Some(entry) = table.get(index * 40..(index + 1) * 40) else {
            break;
        };
        let name_len = entry[..8].iter().position(|byte| *byte == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&entry[..name_len]).into_owned();
        let virtual_size = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
        let virtual_address = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]);
        let raw_size = u32::from_le_bytes([entry[16], entry[17], entry[18], entry[19]]);
        let raw_pointer = u32::from_le_bytes([entry[20], entry[21], entry[22], entry[23]]);
        sections.push(PeSection {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_pointer,
        });
    }
    sections
}

pub(crate) fn parse_optional(optional: &[u8]) -> Option<PeOptional> {
    if optional.len() < 64 {
        return None;
    }
    let magic = u16::from_le_bytes([optional[0], optional[1]]);
    let (image_base, data_directory_start) = match magic {
        0x10b => (
            u64::from(u32::from_le_bytes([
                optional[28],
                optional[29],
                optional[30],
                optional[31],
            ])),
            96usize,
        ),
        0x20b => {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&optional[24..32]);
            (u64::from_le_bytes(raw), 112usize)
        }
        _ => return None,
    };
    let read_u32 = |offset: usize| {
        optional
            .get(offset..offset + 4)
            .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    };
    Some(PeOptional {
        magic,
        size_of_image: read_u32(56)?,
        size_of_headers: read_u32(60)?,
        file_alignment: read_u32(36)?.max(1),
        image_base,
        data_directory_start,
    })
}
