use alloc::string::String;
use alloc::vec::Vec;

const CP437_HIGH: [char; 128] = [
    // 0x80..=0x8F
    '\u{00C7}', '\u{00FC}', '\u{00E9}', '\u{00E2}', '\u{00E4}', '\u{00E0}', '\u{00E5}', '\u{00E7}',
    '\u{00EA}', '\u{00EB}', '\u{00E8}', '\u{00EF}', '\u{00EE}', '\u{00EC}', '\u{00C4}', '\u{00C5}',
    // 0x90..=0x9F
    '\u{00C9}', '\u{00E6}', '\u{00C6}', '\u{00F4}', '\u{00F6}', '\u{00F2}', '\u{00FB}', '\u{00F9}',
    '\u{00FF}', '\u{00D6}', '\u{00DC}', '\u{00A2}', '\u{00A3}', '\u{00A5}', '\u{20A7}', '\u{0192}',
    // 0xA0..=0xAF
    '\u{00E1}', '\u{00ED}', '\u{00F3}', '\u{00FA}', '\u{00F1}', '\u{00D1}', '\u{00AA}', '\u{00BA}',
    '\u{00BF}', '\u{2310}', '\u{00AC}', '\u{00BD}', '\u{00BC}', '\u{00A1}', '\u{00AB}', '\u{00BB}',
    // 0xB0..=0xBF
    '\u{2591}', '\u{2592}', '\u{2593}', '\u{2502}', '\u{2524}', '\u{2561}', '\u{2562}', '\u{2556}',
    '\u{2555}', '\u{2563}', '\u{2551}', '\u{2557}', '\u{255D}', '\u{255C}', '\u{255B}', '\u{2510}',
    // 0xC0..=0xCF
    '\u{2514}', '\u{2534}', '\u{252C}', '\u{251C}', '\u{2500}', '\u{253C}', '\u{255E}', '\u{255F}',
    '\u{255A}', '\u{2554}', '\u{2569}', '\u{2566}', '\u{2560}', '\u{2550}', '\u{256C}', '\u{2567}',
    // 0xD0..=0xDF
    '\u{2568}', '\u{2564}', '\u{2565}', '\u{2559}', '\u{2558}', '\u{2552}', '\u{2553}', '\u{256B}',
    '\u{256A}', '\u{2518}', '\u{250C}', '\u{2588}', '\u{2584}', '\u{258C}', '\u{2590}', '\u{2580}',
    // 0xE0..=0xEF
    '\u{03B1}', '\u{00DF}', '\u{0393}', '\u{03C0}', '\u{03A3}', '\u{03C3}', '\u{00B5}', '\u{03C4}',
    '\u{03A6}', '\u{0398}', '\u{03A9}', '\u{03B4}', '\u{221E}', '\u{03C6}', '\u{03B5}', '\u{2229}',
    // 0xF0..=0xFF
    '\u{2261}', '\u{00B1}', '\u{2265}', '\u{2264}', '\u{2320}', '\u{2321}', '\u{00F7}', '\u{2248}',
    '\u{00B0}', '\u{2219}', '\u{00B7}', '\u{221A}', '\u{207F}', '\u{00B2}', '\u{25A0}', '\u{00A0}',
];

const fn build_cp437_table() -> [char; 256] {
    let mut table = ['\0'; 256];
    let mut rest: &mut [char] = &mut table;
    let mut i: u8 = 0;
    while i < 128 {
        if let [slot, tail @ ..] = rest {
            *slot = i as char;
            rest = tail;
        } else {
            break;
        }
        i += 1;
    }
    let mut hi: &[char] = &CP437_HIGH;
    while let ([slot, tail @ ..], [src, src_tail @ ..]) = (rest, hi) {
        *slot = *src;
        rest = tail;
        hi = src_tail;
    }
    table
}

/// IBM Code Page 437（`0x00..=0x7F` は ASCII、`0x80..=0xFF` は CP437 拡張）から Unicode への 256 要素変換テーブル
pub static CP437_TABLE: [char; 256] = build_cp437_table();

/// IBM Code Page 437 バイト列を損失ゼロで UTF-8 `String` へ変換します。
pub fn decode_cp437(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let ch = CP437_TABLE.get(usize::from(b)).copied().unwrap_or(b as char);
        out.push(ch);
    }
    out
}

/// 文字列を厳格に IBM Code Page 437 バイト列へ変換します（表現不能文字がある場合は `None`）。
pub fn encode_cp437_strict(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii() {
            out.push(ch as u8);
            continue;
        }
        let mut found: Option<u8> = None;
        for (idx, &entry) in CP437_HIGH.iter().enumerate() {
            if entry == ch {
                found = Some((idx as u8).saturating_add(0x80));
                break;
            }
        }
        match found {
            Some(byte) => out.push(byte),
            None => return None,
        }
    }
    Some(out)
}
