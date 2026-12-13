//! The listing and file-ID readers on hand-built buffers: every platform.

use fx_winfs::{
    BadBuffer, DIR_INFO_HEADER, FILE_ID_INFO_LEN, FileId, Listed, OFF_ATTRIBUTES, OFF_END_OF_FILE, OFF_FILE_ID,
    OFF_NAME_LENGTH, OFF_NEXT, OFF_REPARSE_TAG, parse_dir_info, parse_file_id,
};
use proptest::prelude::*;

/// One `FILE_ID_EXTD_DIR_INFO` entry, padded to 8 bytes, its next offset unset.
fn entry(name: &[u16], attributes: u32, tag: u32, size: i64, file: u128) -> Vec<u8> {
    let mut e = vec![0u8; DIR_INFO_HEADER];
    e[OFF_END_OF_FILE..OFF_END_OF_FILE + 8].copy_from_slice(&size.to_le_bytes());
    e[OFF_ATTRIBUTES..OFF_ATTRIBUTES + 4].copy_from_slice(&attributes.to_le_bytes());
    let len = u32::try_from(name.len() * 2).expect("short name");
    e[OFF_NAME_LENGTH..OFF_NAME_LENGTH + 4].copy_from_slice(&len.to_le_bytes());
    e[OFF_REPARSE_TAG..OFF_REPARSE_TAG + 4].copy_from_slice(&tag.to_le_bytes());
    e[OFF_FILE_ID..OFF_FILE_ID + 16].copy_from_slice(&file.to_le_bytes());
    for u in name {
        e.extend_from_slice(&u.to_le_bytes());
    }
    e.resize(e.len().next_multiple_of(8), 0);
    e
}

/// Chains entries as the kernel does: each points at the next, the last at 0.
fn chain(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let mut e = e.clone();
        if i + 1 < entries.len() {
            let next = u32::try_from(e.len()).expect("small entry");
            e[OFF_NEXT..OFF_NEXT + 4].copy_from_slice(&next.to_le_bytes());
        }
        buf.extend_from_slice(&e);
    }
    buf
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn parse(buf: &[u8]) -> Result<Vec<Listed>, BadBuffer> {
    let mut out = Vec::new();
    parse_dir_info(buf, &mut out).map(|()| out)
}

fn set_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn every_field_is_read_from_its_offset_and_dots_are_dropped() {
    let buf = chain(&[
        entry(&utf16("."), 0x10, 0, 0, 1),
        entry(&utf16(".."), 0x10, 0, 0, 2),
        entry(
            &utf16("a.rs"),
            0x20,
            0,
            12_345,
            0x0011_2233_4455_6677_8899_aabb_ccdd_eeff,
        ),
        entry(&utf16("link"), 0x410, 0xA000_0003, 0, 7),
        entry(&[0xD800, 0x61], 0x80, 0, i64::MAX, u128::MAX),
    ]);
    assert_eq!(
        parse(&buf).expect("well formed"),
        [
            Listed {
                name: utf16("a.rs"),
                attributes: 0x20,
                reparse_tag: 0,
                size: 12_345,
                file: 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff,
            },
            Listed {
                name: utf16("link"),
                attributes: 0x410,
                reparse_tag: 0xA000_0003,
                size: 0,
                file: 7,
            },
            Listed {
                name: vec![0xD800, 0x61],
                attributes: 0x80,
                reparse_tag: 0,
                size: u64::try_from(i64::MAX).expect("positive"),
                file: u128::MAX,
            },
        ]
    );
}

#[test]
fn only_the_exact_dot_names_are_dropped() {
    let buf = chain(&[entry(&utf16("..."), 0, 0, 0, 1), entry(&utf16(".a"), 0, 0, 0, 2)]);
    let names: Vec<Vec<u16>> = parse(&buf).expect("ok").into_iter().map(|l| l.name).collect();
    assert_eq!(names, [utf16("..."), utf16(".a")]);
}

#[test]
fn the_chain_ends_at_a_zero_next_offset_whatever_follows() {
    let mut buf = chain(&[entry(&utf16("a"), 0, 0, 0, 1)]);
    buf.extend_from_slice(&[0xFF; 200]);
    assert_eq!(parse(&buf).expect("ok").len(), 1);
}

#[test]
fn each_malformed_entry_is_refused_where_it_is() {
    let good = entry(&utf16("ab"), 0, 0, 0, 1);
    let second = |mutate: &dyn Fn(&mut Vec<u8>)| {
        let mut e = good.clone();
        mutate(&mut e);
        chain(&[good.clone(), e])
    };
    let at = good.len();
    let cases: Vec<(&str, Vec<u8>, BadBuffer)> = vec![
        (
            "truncated header",
            good[..DIR_INFO_HEADER - 1].to_vec(),
            BadBuffer {
                at: 0,
                why: "header runs past the buffer",
            },
        ),
        (
            "empty name",
            second(&|e| set_u32(e, OFF_NAME_LENGTH, 0)),
            BadBuffer { at, why: "empty name" },
        ),
        (
            "odd name length",
            second(&|e| set_u32(e, OFF_NAME_LENGTH, 3)),
            BadBuffer {
                at,
                why: "name length is not a whole number of UTF-16 units",
            },
        ),
        (
            "name past the end",
            second(&|e| set_u32(e, OFF_NAME_LENGTH, 64)),
            BadBuffer {
                at,
                why: "name runs past the buffer",
            },
        ),
        (
            "negative size",
            second(&|e| e[OFF_END_OF_FILE..OFF_END_OF_FILE + 8].copy_from_slice(&(-1i64).to_le_bytes())),
            BadBuffer {
                at,
                why: "negative size",
            },
        ),
        (
            "next inside this entry",
            {
                let mut b = chain(&[good.clone(), good.clone()]);
                set_u32(&mut b, OFF_NEXT, u32::try_from(DIR_INFO_HEADER).expect("small"));
                b
            },
            BadBuffer {
                at: 0,
                why: "next entry overlaps this one or is misaligned",
            },
        ),
        (
            "next misaligned",
            {
                let mut b = chain(&[good.clone(), good.clone()]);
                set_u32(&mut b, OFF_NEXT, u32::try_from(good.len() + 4).expect("small"));
                b
            },
            BadBuffer {
                at: 0,
                why: "next entry overlaps this one or is misaligned",
            },
        ),
        (
            "next past the end",
            {
                let mut b = chain(&[good.clone(), good.clone()]);
                set_u32(&mut b, OFF_NEXT, 4096);
                b
            },
            BadBuffer {
                at: 4096,
                why: "header runs past the buffer",
            },
        ),
    ];
    for (what, buf, want) in cases {
        assert_eq!(parse(&buf), Err(want), "{what}");
    }
}

#[test]
fn a_fault_after_good_entries_is_still_an_error() {
    // `list` turns the error into `InvalidData` and drops `out`, so a partial
    // chain never reaches the walk.
    let mut b = chain(&[entry(&utf16("a"), 0, 0, 0, 1), entry(&utf16("b"), 0, 0, 0, 2)]);
    let second = entry(&utf16("a"), 0, 0, 0, 1).len();
    set_u32(&mut b, second + OFF_NAME_LENGTH, 0);
    let before = Listed {
        name: utf16("kept"),
        attributes: 0,
        reparse_tag: 0,
        size: 0,
        file: 9,
    };
    let mut out = vec![before.clone()];
    assert_eq!(
        parse_dir_info(&b, &mut out),
        Err(BadBuffer {
            at: second,
            why: "empty name"
        })
    );
    assert_eq!(out, [before], "the good first entry is not left behind");
}

#[test]
fn file_id_info_is_volume_then_id() {
    let mut buf = [0u8; FILE_ID_INFO_LEN];
    buf[..8].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    buf[8..].copy_from_slice(&0x1112_1314_1516_1718_191a_1b1c_1d1e_1f20u128.to_le_bytes());
    assert_eq!(
        parse_file_id(&buf),
        Some(FileId {
            volume: 0x0102_0304_0506_0708,
            file: 0x1112_1314_1516_1718_191a_1b1c_1d1e_1f20,
        })
    );
    assert_eq!(parse_file_id(&buf[..FILE_ID_INFO_LEN - 1]), None);
}

fn arb_listed() -> impl Strategy<Value = Listed> {
    (
        prop::collection::vec(any::<u16>(), 1..40),
        any::<u32>(),
        any::<u32>(),
        0..=i64::MAX,
        any::<u128>(),
    )
        .prop_filter("not a dot name", |(n, ..)| n != &[0x2E] && n != &[0x2E, 0x2E])
        .prop_map(|(name, attributes, reparse_tag, size, file)| Listed {
            name,
            attributes,
            reparse_tag,
            size: u64::try_from(size).expect("non-negative"),
            file,
        })
}

proptest! {
    #[test]
    fn any_well_formed_chain_reads_back_exactly(listed in prop::collection::vec(arb_listed(), 1..30)) {
        let entries: Vec<Vec<u8>> = listed
            .iter()
            .map(|l| entry(&l.name, l.attributes, l.reparse_tag, i64::try_from(l.size).expect("fits"), l.file))
            .collect();
        prop_assert_eq!(parse(&chain(&entries)).expect("well formed"), listed);
    }

    #[test]
    fn arbitrary_bytes_never_panic_and_never_read_past_the_buffer(buf in prop::collection::vec(any::<u8>(), 0..600)) {
        if let Ok(out) = parse(&buf) {
            for l in out {
                prop_assert!(l.name.len() * 2 + DIR_INFO_HEADER <= buf.len());
            }
        }
    }
}
