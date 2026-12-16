use alloc::string::String;
use dotrs::System::Environment;

use crate::common::UnicodeNameNormalization;

const COMBINING_DAKUTEN: char = '\u{3099}';
const COMBINING_HANDAKUTEN: char = '\u{309A}';

const fn compose_dakuten_pair(base: char) -> Option<char> {
    match base {
        // ひらがな（う・か行・さ行・た行・は行・ゝ）
        '\u{3046}' => Some('\u{3094}'), // う -> ゔ
        '\u{304B}' => Some('\u{304C}'), // か -> が
        '\u{304D}' => Some('\u{304E}'), // き -> ぎ
        '\u{304F}' => Some('\u{3050}'), // く -> ぐ
        '\u{3051}' => Some('\u{3052}'), // け -> げ
        '\u{3053}' => Some('\u{3054}'), // こ -> ご
        '\u{3055}' => Some('\u{3056}'), // さ -> ざ
        '\u{3057}' => Some('\u{3058}'), // し -> じ
        '\u{3059}' => Some('\u{305A}'), // す -> ず
        '\u{305B}' => Some('\u{305C}'), // せ -> ぜ
        '\u{305D}' => Some('\u{305E}'), // そ -> ぞ
        '\u{305F}' => Some('\u{3060}'), // た -> だ
        '\u{3061}' => Some('\u{3062}'), // ち -> ぢ
        '\u{3064}' => Some('\u{3065}'), // つ -> づ
        '\u{3066}' => Some('\u{3067}'), // て -> で
        '\u{3068}' => Some('\u{3069}'), // と -> ど
        '\u{306F}' => Some('\u{3070}'), // は -> ば
        '\u{3072}' => Some('\u{3073}'), // ひ -> び
        '\u{3075}' => Some('\u{3076}'), // ふ -> ぶ
        '\u{3078}' => Some('\u{3079}'), // へ -> べ
        '\u{307B}' => Some('\u{307C}'), // ほ -> ぼ
        '\u{309D}' => Some('\u{309E}'), // ゝ -> ゞ
        // カタカナ（ウ・カ行・サ行・タ行・ハ行・ワヰヱヲ・ヽ）
        '\u{30A6}' => Some('\u{30F4}'), // ウ -> ヴ
        '\u{30AB}' => Some('\u{30AC}'), // カ -> ガ
        '\u{30AD}' => Some('\u{30AE}'), // キ -> ギ
        '\u{30AF}' => Some('\u{30B0}'), // ク -> グ
        '\u{30B1}' => Some('\u{30B2}'), // ケ -> ゲ
        '\u{30B3}' => Some('\u{30B4}'), // コ -> ゴ
        '\u{30B5}' => Some('\u{30B6}'), // サ -> ザ
        '\u{30B7}' => Some('\u{30B8}'), // シ -> ジ
        '\u{30B9}' => Some('\u{30BA}'), // ス -> ズ
        '\u{30BB}' => Some('\u{30BC}'), // セ -> ゼ
        '\u{30BD}' => Some('\u{30BE}'), // ソ -> ゾ
        '\u{30BF}' => Some('\u{30C0}'), // タ -> ダ
        '\u{30C1}' => Some('\u{30C2}'), // チ -> ヂ
        '\u{30C4}' => Some('\u{30C5}'), // ツ -> ヅ
        '\u{30C6}' => Some('\u{30C7}'), // テ -> デ
        '\u{30C8}' => Some('\u{30C9}'), // ト -> ド
        '\u{30CF}' => Some('\u{30D0}'), // ハ -> バ
        '\u{30D2}' => Some('\u{30D3}'), // ヒ -> ビ
        '\u{30D5}' => Some('\u{30D6}'), // フ -> ブ
        '\u{30D8}' => Some('\u{30D9}'), // ヘ -> ベ
        '\u{30DB}' => Some('\u{30DC}'), // ホ -> ボ
        '\u{30EF}' => Some('\u{30F7}'), // ワ -> ヷ
        '\u{30F0}' => Some('\u{30F8}'), // ヰ -> ヸ
        '\u{30F1}' => Some('\u{30F9}'), // ヱ -> ヹ
        '\u{30F2}' => Some('\u{30FA}'), // ヲ -> ヺ
        '\u{30FD}' => Some('\u{30FE}'), // ヽ -> ヾ
        _ => None,
    }
}

const fn compose_handakuten_pair(base: char) -> Option<char> {
    match base {
        // ひらがな（は行）
        '\u{306F}' => Some('\u{3071}'), // は -> ぱ
        '\u{3072}' => Some('\u{3074}'), // ひ -> ぴ
        '\u{3075}' => Some('\u{3077}'), // ふ -> ぷ
        '\u{3078}' => Some('\u{307A}'), // へ -> ぺ
        '\u{307B}' => Some('\u{307D}'), // ほ -> ぽ
        // カタカナ（ハ行）
        '\u{30CF}' => Some('\u{30D1}'), // ハ -> パ
        '\u{30D2}' => Some('\u{30D4}'), // ヒ -> ピ
        '\u{30D5}' => Some('\u{30D7}'), // フ -> プ
        '\u{30D8}' => Some('\u{30DA}'), // ヘ -> ペ
        '\u{30DB}' => Some('\u{30DD}'), // ホ -> ポ
        _ => None,
    }
}

/// 結合濁点 (`U+3099`) と結合半濁点 (`U+309A`) のみを基底文字と 1 文字の NFC 文字へ合成します。
///
/// 単独濁点 `゛` (`U+309B`)・単独半濁点 `゜` (`U+309C`)・半角 `ﾞ` (`U+FF9E`)・`ﾟ` (`U+FF9F`) は変更しません。
pub fn compose_japanese_voiced_marks(input: &str) -> String {
    if !input.contains(COMBINING_DAKUTEN) && !input.contains(COMBINING_HANDAKUTEN) {
        return String::from(input);
    }

    let mut out = String::with_capacity(input.len());
    let mut pending: Option<char> = None;

    for ch in input.chars() {
        if let Some(prev) = pending {
            if ch == COMBINING_DAKUTEN
                && let Some(composed) = compose_dakuten_pair(prev)
            {
                out.push(composed);
                pending = None;
                continue;
            }
            if ch == COMBINING_HANDAKUTEN
                && let Some(composed) = compose_handakuten_pair(prev)
            {
                out.push(composed);
                pending = None;
                continue;
            }
            out.push(prev);
        }
        pending = Some(ch);
    }

    if let Some(last) = pending {
        out.push(last);
    }

    out
}

/// 展開時の正規化モードと macOS シグネチャの有無から結合濁点・半濁点の合成を行うべきかを判定します。
pub fn should_compose_for_extract(
    mode: UnicodeNameNormalization,
    archive_has_macos_signature: bool,
) -> bool {
    match mode {
        UnicodeNameNormalization::Auto => Environment::is_windows() || archive_has_macos_signature,
        UnicodeNameNormalization::ComposeVoicedMarks => true,
        UnicodeNameNormalization::Preserve => false,
    }
}

/// 展開時の NFD 濁点・半濁点 3 モード正規化を適用したエントリ名文字列を返します。
pub fn normalize_name_for_extract(
    raw_name: &str,
    mode: UnicodeNameNormalization,
    archive_has_macos_signature: bool,
) -> String {
    if should_compose_for_extract(mode, archive_has_macos_signature) {
        compose_japanese_voiced_marks(raw_name)
    } else {
        String::from(raw_name)
    }
}

/// エントリ名が macOS 由来の `__MACOSX` または AppleDouble (`._*` / `.DS_Store`) メタデータかを判定します。
pub fn is_apple_double_or_macos_meta(entry_name: &str) -> bool {
    let mut last_non_empty: Option<&str> = None;
    for seg in entry_name.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        if seg == "__MACOSX" {
            return true;
        }
        last_non_empty = Some(seg);
    }

    match last_non_empty {
        Some(name) => name.starts_with("._") || name == ".DS_Store",
        None => false,
    }
}
