//! SCSI block command set (subset of SBC-3 / SPC-4) for one direct-access LUN.

use crate::{BlockDevice, Config, IoError};

pub const NO_SENSE: u8 = 0x00;
pub const MEDIUM_ERROR: u8 = 0x03;
pub const ILLEGAL_REQUEST: u8 = 0x05;
pub const DATA_PROTECT: u8 = 0x07;

const GOOD: u8 = 0x00;
const CHECK_CONDITION: u8 = 0x02;

pub struct Outcome {
    pub status: u8,
    pub data: Vec<u8>,
    pub sense: Vec<u8>,
}

impl Outcome {
    fn good(data: Vec<u8>) -> Self {
        Self { status: GOOD, data, sense: Vec::new() }
    }
    pub fn check(key: u8, asc: u8, ascq: u8) -> Self {
        let mut s = vec![0u8; 18];
        s[0] = 0x70;
        s[2] = key;
        s[7] = 10;
        s[12] = asc;
        s[13] = ascq;
        Self { status: CHECK_CONDITION, data: Vec::new(), sense: s }
    }
    fn io(e: IoError) -> Self {
        match e {
            IoError::Corrupt => Self::check(MEDIUM_ERROR, 0x11, 0x00), // unrecovered read error
            IoError::WriteProtected => Self::check(DATA_PROTECT, 0x27, 0x00),
            IoError::OutOfRange => Self::check(ILLEGAL_REQUEST, 0x21, 0x00),
            IoError::Other => Self::check(MEDIUM_ERROR, 0x0C, 0x00),
        }
    }
}

fn be16(b: &[u8]) -> u32 {
    u16::from_be_bytes([b[0], b[1]]) as u32
}
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().unwrap())
}

fn pad(s: &str, n: usize) -> Vec<u8> {
    let mut v: Vec<u8> = s.bytes().filter(|b| b.is_ascii_graphic() || *b == b' ').take(n).collect();
    v.resize(n, b' ');
    v
}

fn truncate(mut v: Vec<u8>, alloc: u32) -> Outcome {
    v.truncate(alloc as usize);
    Outcome::good(v)
}

fn inquiry(cdb: &[u8], cfg: &Config) -> Outcome {
    let evpd = cdb[1] & 1 != 0;
    let page = cdb[2];
    let alloc = be16(&cdb[3..5]);
    if !evpd {
        if page != 0 {
            return Outcome::check(ILLEGAL_REQUEST, 0x24, 0);
        }
        let mut v = vec![0u8; 96];
        v[0] = 0x00; // direct-access block device
        v[2] = 0x06; // SPC-4
        v[3] = 0x02; // response data format
        v[4] = 91;
        // Version descriptors: SAM-5, iSCSI, SPC-4, SBC-3.
        for (i, d) in [0x00A0u16, 0x0960, 0x0460, 0x04C0].iter().enumerate() {
            v[58 + i * 2..60 + i * 2].copy_from_slice(&d.to_be_bytes());
        }
        v[7] = 0x02; // CmdQue
        v[8..16].copy_from_slice(&pad("HEXSEAL", 8));
        v[16..32].copy_from_slice(&pad("Encrypted Vault", 16));
        v[32..36].copy_from_slice(&pad("1.1", 4));
        return truncate(v, alloc);
    }
    let body: Vec<u8> = match page {
        0x00 => vec![0x00, 0x80, 0x83, 0xB0, 0xB1],
        0x80 => pad(&cfg.serial, cfg.serial.len().clamp(1, 32)),
        0x83 => {
            // T10 vendor ID designator: "HEXSEAL " + serial.
            let mut id = pad("HEXSEAL", 8);
            id.extend_from_slice(cfg.serial.as_bytes());
            let mut d = vec![0x02, 0x01, 0x00, id.len() as u8];
            d.extend_from_slice(&id);
            d
        }
        0xB0 => {
            // Block limits: max transfer 8192 blocks (32 MiB with 4 KiB blocks).
            let mut d = vec![0u8; 60];
            d[4..8].copy_from_slice(&8192u32.to_be_bytes());
            d[8..12].copy_from_slice(&256u32.to_be_bytes());
            d
        }
        0xB1 => {
            let mut d = vec![0u8; 60];
            d[0..2].copy_from_slice(&1u16.to_be_bytes()); // non-rotating medium
            d
        }
        _ => return Outcome::check(ILLEGAL_REQUEST, 0x24, 0),
    };
    let mut v = vec![0x00, page];
    v.extend_from_slice(&(body.len() as u16).to_be_bytes());
    v.extend_from_slice(&body);
    truncate(v, alloc)
}

fn mode_sense(dev: &dyn BlockDevice, cdb: &[u8], ten: bool) -> Outcome {
    let page = cdb[2] & 0x3f;
    let alloc = if ten { be16(&cdb[7..9]) } else { cdb[4] as u32 };
    let mut pages = Vec::new();
    if page == 0x08 || page == 0x3f {
        // Caching page: write cache disabled, read cache enabled.
        let mut p = vec![0u8; 20];
        p[0] = 0x08;
        p[1] = 18;
        pages.extend_from_slice(&p);
    }
    if page == 0x0A || page == 0x3f {
        let mut p = vec![0u8; 12];
        p[0] = 0x0A;
        p[1] = 10;
        pages.extend_from_slice(&p);
    }
    if pages.is_empty() && page != 0x3f && page != 0 {
        return Outcome::check(ILLEGAL_REQUEST, 0x24, 0);
    }
    // WP bit plus DPOFUA (DPO and FUA are honoured).
    let wp = if dev.read_only() { 0x80 } else { 0 } | 0x10;
    let mut v = if ten {
        let len = (6 + pages.len()) as u16;
        let mut h = vec![0u8; 8];
        h[0..2].copy_from_slice(&len.to_be_bytes());
        h[3] = wp;
        h
    } else {
        vec![(3 + pages.len()) as u8, 0, wp, 0]
    };
    v.extend_from_slice(&pages);
    truncate(v, alloc)
}

fn rw(dev: &dyn BlockDevice, lba: u64, blocks: u32, write: bool, data: &[u8]) -> Outcome {
    let bs = dev.block_size() as usize;
    if lba.checked_add(blocks as u64).is_none_or(|e| e > dev.blocks()) {
        return Outcome::check(ILLEGAL_REQUEST, 0x21, 0);
    }
    if blocks > 8192 {
        return Outcome::check(ILLEGAL_REQUEST, 0x24, 0);
    }
    let len = blocks as usize * bs;
    if write {
        if dev.read_only() {
            return Outcome::check(DATA_PROTECT, 0x27, 0);
        }
        if data.len() < len {
            return Outcome::check(ILLEGAL_REQUEST, 0x24, 0);
        }
        if blocks == 0 {
            return Outcome::good(Vec::new());
        }
        match dev.write(lba, &data[..len]) {
            Ok(()) => Outcome::good(Vec::new()),
            Err(e) => Outcome::io(e),
        }
    } else {
        let mut buf = vec![0u8; len];
        if blocks == 0 {
            return Outcome::good(buf);
        }
        match dev.read(lba, &mut buf) {
            Ok(()) => Outcome::good(buf),
            Err(e) => Outcome::io(e),
        }
    }
}

/// Force Unit Access: make the data durable before reporting success.
fn fua(dev: &dyn BlockDevice, cdb: &[u8; 16], o: Outcome) -> Outcome {
    let is_write = matches!(cdb[0], 0x2A | 0x2E | 0x8A | 0x8E);
    if o.status == GOOD && is_write && cdb[1] & 0x08 != 0
        && let Err(e) = dev.flush() {
            return Outcome::io(e);
        }
    o
}

fn verify(dev: &dyn BlockDevice, lba: u64, blocks: u32, bytchk: u8, wdata: &[u8]) -> Outcome {
    if bytchk > 1 {
        return Outcome::check(ILLEGAL_REQUEST, 0x24, 0);
    }
    let read = rw(dev, lba, blocks, false, &[]);
    if read.status != GOOD || bytchk == 0 {
        return if read.status == GOOD { Outcome::good(Vec::new()) } else { read };
    }
    if wdata.len() < read.data.len() {
        return Outcome::check(ILLEGAL_REQUEST, 0x24, 0);
    }
    if wdata[..read.data.len()] != read.data[..] {
        return Outcome::check(0x0E, 0x1D, 0); // MISCOMPARE during verify
    }
    Outcome::good(Vec::new())
}

pub fn execute(dev: &dyn BlockDevice, cdb: &[u8; 16], wdata: &[u8], cfg: &Config) -> Outcome {
    let blocks = dev.blocks();
    let bs = dev.block_size();
    match cdb[0] {
        0x00 => Outcome::good(Vec::new()),                         // TEST UNIT READY
        0x03 => truncate(Outcome::check(NO_SENSE, 0, 0).sense, cdb[4] as u32), // REQUEST SENSE
        0x12 => inquiry(cdb, cfg),
        0x1A => mode_sense(dev, cdb, false),
        0x5A => mode_sense(dev, cdb, true),
        0x1B | 0x1E => Outcome::good(Vec::new()), // START STOP UNIT, PREVENT ALLOW MEDIUM REMOVAL
        0x35 | 0x91 => match dev.flush() {
            Ok(()) => Outcome::good(Vec::new()),
            Err(e) => Outcome::io(e),
        },
        0x25 => {
            let last = (blocks.saturating_sub(1)).min(0xffff_ffff) as u32;
            let mut v = Vec::with_capacity(8);
            v.extend_from_slice(&last.to_be_bytes());
            v.extend_from_slice(&bs.to_be_bytes());
            Outcome::good(v)
        }
        0x9E if cdb[1] & 0x1f == 0x10 => {
            let mut v = vec![0u8; 32];
            v[0..8].copy_from_slice(&blocks.saturating_sub(1).to_be_bytes());
            v[8..12].copy_from_slice(&bs.to_be_bytes());
            truncate(v, be32(&cdb[10..14]))
        }
        0xA0 => {
            let mut v = vec![0u8; 16];
            v[3] = 8; // one LUN (LUN 0)
            truncate(v, be32(&cdb[6..10]))
        }
        0x28 | 0x2A | 0x2E | 0x88 | 0x8A | 0x8E | 0x2F | 0x8F if cdb[1] & 0xE0 != 0 => {
            // RDPROTECT / WRPROTECT / VRPROTECT: protection information is not supported.
            Outcome::check(ILLEGAL_REQUEST, 0x24, 0)
        }
        0x08 | 0x0A => {
            let lba = (((cdb[1] & 0x1f) as u64) << 16) | ((cdb[2] as u64) << 8) | cdb[3] as u64;
            let n = if cdb[4] == 0 { 256 } else { cdb[4] as u32 };
            rw(dev, lba, n, cdb[0] == 0x0A, wdata)
        }
        0x28 | 0x2A | 0x2E => fua(dev, cdb, rw(dev, be32(&cdb[2..6]) as u64, be16(&cdb[7..9]), cdb[0] != 0x28, wdata)),
        0x88 | 0x8A | 0x8E => fua(dev, cdb, rw(dev, be64(&cdb[2..10]), be32(&cdb[10..14]), cdb[0] != 0x88, wdata)),
        0x2F => verify(dev, be32(&cdb[2..6]) as u64, be16(&cdb[7..9]), (cdb[1] >> 1) & 3, wdata),
        0x8F => verify(dev, be64(&cdb[2..10]), be32(&cdb[10..14]), (cdb[1] >> 1) & 3, wdata),
        _ => Outcome::check(ILLEGAL_REQUEST, 0x20, 0),
    }
}
