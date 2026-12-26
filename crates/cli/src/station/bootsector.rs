//! Which FAT file system a partition has, from its first sector. The fuzz target `boot_sector` includes this file.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Fat32,
    ExFat,
    /// FAT12 or FAT16: the station does not use it as it is.
    SmallFat,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSystem {
    pub kind: Kind,
    /// The volume label, printable. Empty without one, and for exFAT, which keeps it elsewhere.
    pub label: String,
    /// The volume serial number, which formatting makes anew.
    pub serial: u32,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Fat32 => "FAT32",
            Kind::ExFat => "exFAT",
            Kind::SmallFat => "FAT16",
        }
    }

    /// The station can use a stick with this file system without erasing it.
    pub fn usable(self) -> bool {
        self != Kind::SmallFat
    }
}

/// The file system that starts with `sector` (512 bytes), if it is a FAT one.
pub fn identify(sector: &[u8]) -> Option<FileSystem> {
    let s: &[u8; 512] = sector.get(..512)?.try_into().ok()?;
    if s[510..] != [0x55, 0xaa] {
        return None;
    }
    let (kind, label, serial) = if &s[3..11] == b"EXFAT   " {
        (Kind::ExFat, &s[..0], 100)
    } else if &s[82..87] == b"FAT32" {
        (Kind::Fat32, &s[71..82], 67)
    } else if &s[54..57] == b"FAT" {
        (Kind::SmallFat, &s[43..54], 39)
    } else {
        return None;
    };
    let label = label.iter().map(|&b| if b == b' ' || b.is_ascii_graphic() { b as char } else { '?' });
    let label = label.collect::<String>().trim().to_string();
    let serial = u32::from_le_bytes(s[serial..serial + 4].try_into().ok()?);
    // What mkfs writes for "no label".
    let label = if label == "NO NAME" { String::new() } else { label };
    Some(FileSystem { kind, label, serial })
}
