/// Pure OEP comparison model shared by disk and remote PE readers.

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OepSection {
    pub name: String,
    pub virtual_address: u32,
    pub span: u64,
}

#[derive(Clone, Debug, Default)]
pub struct OepSide {
    pub entry_rva: Option<u32>,
    pub image_base: Option<u64>,
    pub sections: Vec<OepSection>,
    pub bytes: Vec<u8>,
    pub error: Option<String>,
    pub bytes_error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OepConclusion {
    Match,
    EntryRvaMismatch,
    EntryBytesMismatch,
    Unreadable,
}

#[derive(Clone, Debug)]
pub struct OepComparison {
    pub disk: OepSide,
    pub memory: OepSide,
    pub conclusion: OepConclusion,
}

pub fn section_for_rva(sections: &[OepSection], rva: u32) -> Option<&str> {
    sections
        .iter()
        .find(|section| {
            rva >= section.virtual_address
                && u64::from(rva) < u64::from(section.virtual_address).saturating_add(section.span)
        })
        .map(|section| section.name.as_str())
        .filter(|name| !name.is_empty())
}

pub fn compare(disk: OepSide, memory: OepSide) -> OepComparison {
    let conclusion = if disk.error.is_some() || memory.error.is_some() {
        OepConclusion::Unreadable
    } else if matches!((disk.entry_rva, memory.entry_rva), (Some(a), Some(b)) if a != b) {
        OepConclusion::EntryRvaMismatch
    } else if disk.bytes_error.is_some() || memory.bytes_error.is_some() {
        OepConclusion::Unreadable
    } else if disk.entry_rva.is_none() || memory.entry_rva.is_none() {
        OepConclusion::Unreadable
    } else if disk.bytes == memory.bytes {
        OepConclusion::Match
    } else {
        OepConclusion::EntryBytesMismatch
    };
    OepComparison {
        disk,
        memory,
        conclusion,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn side(rva: u32, bytes: &[u8]) -> OepSide {
        OepSide {
            entry_rva: Some(rva),
            image_base: Some(0x1000),
            sections: vec![OepSection {
                name: ".text".into(),
                virtual_address: 0x100,
                span: 0x200,
            }],
            bytes: bytes.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn section_lookup_finds_containing_section() {
        let sections = side(0x100, &[]).sections;
        assert_eq!(section_for_rva(&sections, 0x100), Some(".text"));
        assert_eq!(section_for_rva(&sections, 0x2ff), Some(".text"));
        assert_eq!(section_for_rva(&sections, 0x300), None);
    }

    #[test]
    fn conclusions_cover_match_rva_bytes_and_errors() {
        assert_eq!(
            compare(side(0x110, &[1, 2]), side(0x110, &[1, 2])).conclusion,
            OepConclusion::Match
        );
        assert_eq!(
            compare(side(0x110, &[1, 2]), side(0x120, &[1, 2])).conclusion,
            OepConclusion::EntryRvaMismatch
        );
        assert_eq!(
            compare(side(0x110, &[1, 2]), side(0x110, &[1, 3])).conclusion,
            OepConclusion::EntryBytesMismatch
        );
        let mut failed = side(0x110, &[]);
        failed.error = Some("file not found".into());
        assert_eq!(
            compare(failed, side(0x110, &[1, 2])).conclusion,
            OepConclusion::Unreadable
        );
        let mut unreadable = side(0x110, &[]);
        unreadable.bytes_error = Some("memory unreadable".into());
        assert_eq!(
            compare(side(0x110, &[1, 2]), unreadable).conclusion,
            OepConclusion::Unreadable
        );
    }
}
