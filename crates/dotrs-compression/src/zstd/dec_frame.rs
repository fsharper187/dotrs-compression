use alloc::vec::Vec;
use dotrs::System::IO::Hashing::XxHash64;

use crate::common::{
    CompressionError, CompressionErrorKind, CompressionResult, RingWindow, SansIoDecoder,
};

use super::dec_block::BlockDecodeContext;
use super::dict::ZstdDictionary;
use super::fse::FseDecodeTable;
use super::huff::ZstdHuffDecoder;

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_SKIPPABLE_MAGIC_MIN: u32 = 0x184D_2A50;
const ZSTD_SKIPPABLE_MAGIC_MAX: u32 = 0x184D_2A5F;
const DEFAULT_MAX_WINDOW_SIZE: usize = 128 * 1024 * 1024;
const MAX_BLOCK_SIZE_LIMIT: usize = 128 * 1024;
const MIN_WINDOW_LOG: u8 = 10;
const MAX_WINDOW_LOG: u8 = 30;
const INITIAL_WINDOW_ALLOC_CAP: usize = 64 * 1024;

#[inline]
const fn corrupt(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::CorruptData, msg)
}

#[inline]
const fn eof_err(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::UnexpectedEof, msg)
}

/// Zstandard デコーダの動作オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZstdDecoderOptions {
    /// 許容する最大ウィンドウサイズ（バイト）。超過時はメモリ確保前に拒否します。
    pub max_window_size: usize,
    /// デコーダ全体で許容する最大展開出力バイト数（`None` の場合は無制限）。
    pub max_output_size: Option<u64>,
}

impl Default for ZstdDecoderOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl ZstdDecoderOptions {
    /// 既定値（最大ウィンドウ 128 MiB、出力上限なし）のオプションを生成します。
    pub const fn new() -> Self {
        Self {
            max_window_size: DEFAULT_MAX_WINDOW_SIZE,
            max_output_size: None,
        }
    }

    /// 許容する最大ウィンドウサイズ（バイト）を設定します。
    pub const fn with_max_window_size(mut self, bytes: usize) -> Self {
        self.max_window_size = bytes;
        self
    }

    /// デコーダ全体で許容する最大展開出力バイト数を設定します。
    pub const fn with_max_output_size(mut self, bytes: Option<u64>) -> Self {
        self.max_output_size = bytes;
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameDecodeState {
    BetweenFrames,
    SkippableSize,
    SkippablePayload,
    FrameHeaderDesc,
    FrameHeaderRest { expected_len: usize },
    BlockHeader,
    BlockPayload {
        last_block: bool,
        block_type: u8,
        block_size: usize,
        payload_len: usize,
    },
    Checksum,
    Finished,
}

#[derive(Clone, Copy, Debug)]
struct FrameHeader {
    max_block_size: usize,
    max_window_distance: usize,
    frame_content_size: Option<u64>,
    content_checksum: bool,
}

/// RFC 8878 準拠・連結マルチフレームおよび Skippable フレーム対応の Sans-I/O Zstandard デコーダ
#[derive(Clone, Debug)]
pub struct ZstdDecoder {
    options: ZstdDecoderOptions,
    state: FrameDecodeState,
    header_buf: Vec<u8>,
    frame_header: Option<FrameHeader>,
    block_ctx: BlockDecodeContext,
    window: Option<RingWindow>,
    xxh64: XxHash64,
    frame_decoded_bytes: u64,
    total_decoded_bytes: u64,
    skippable_remaining: u32,
    frame_count: usize,
    dict_id: u32,
    dict_content: Vec<u8>,
    dict_huff: Option<ZstdHuffDecoder>,
    dict_fse: Option<(FseDecodeTable, FseDecodeTable, FseDecodeTable)>,
    dict_rep: Option<[u32; 3]>,
}

impl Default for ZstdDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ZstdDecoder {
    /// 既定オプションで `ZstdDecoder` を生成します。
    pub fn new() -> Self {
        Self::with_options(ZstdDecoderOptions::new())
    }

    /// 指定オプションで `ZstdDecoder` を生成します。
    pub fn with_options(options: ZstdDecoderOptions) -> Self {
        Self {
            options,
            state: FrameDecodeState::BetweenFrames,
            header_buf: Vec::with_capacity(16),
            frame_header: None,
            block_ctx: BlockDecodeContext::new(),
            window: None,
            xxh64: XxHash64::with_seed(0),
            frame_decoded_bytes: 0,
            total_decoded_bytes: 0,
            skippable_remaining: 0,
            frame_count: 0,
            dict_id: 0,
            dict_content: Vec::new(),
            dict_huff: None,
            dict_fse: None,
            dict_rep: None,
        }
    }

    /// 指定オプションと辞書を用いて `ZstdDecoder` を生成します。
    pub fn with_dictionary(options: ZstdDecoderOptions, dict: ZstdDictionary) -> Self {
        let mut dec = Self::with_options(options);
        dec.dict_id = dict.dictionary_id();
        dec.dict_content = dict.content().to_vec();
        if let Some((huff, fse, rep)) = dict.build_decode_tables() {
            dec.dict_huff = Some(huff);
            dec.dict_fse = Some(fse);
            dec.dict_rep = Some(rep);
        }
        dec
    }

    /// デコーダの進行状態を初期状態へリセットします。
    pub fn reset(&mut self) {
        self.state = FrameDecodeState::BetweenFrames;
        self.header_buf.clear();
        self.frame_header = None;
        self.block_ctx.reset_for_frame(None, None, None);
        if let Some(win) = self.window.as_mut() {
            win.reset();
        }
        self.xxh64.reset();
        self.frame_decoded_bytes = 0;
        self.total_decoded_bytes = 0;
        self.skippable_remaining = 0;
        self.frame_count = 0;
    }

    /// これまでに検証完了したフレーム数（Skippable フレーム含む）を返します。
    pub const fn frame_count(&self) -> usize {
        self.frame_count
    }

    /// 入力チャンクを復号して `output` へ追記し、`(消費バイト数, 完了フラグ)` を返します。
    pub fn decode_step(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        eof: bool,
    ) -> CompressionResult<(usize, bool)> {
        if self.state == FrameDecodeState::Finished {
            return Ok((0, true));
        }

        let mut pos = 0usize;
        loop {
            match self.state {
                FrameDecodeState::BetweenFrames => {
                    if self.header_buf.is_empty() && pos >= input.len() {
                        if eof {
                            if self.frame_count > 0 {
                                self.state = FrameDecodeState::Finished;
                                return Ok((pos, true));
                            }
                            return Err(eof_err(
                                "Zstandard 入力が空のためフレームを検出できませんでした",
                            ));
                        }
                        return Ok((pos, false));
                    }

                    if !self.fill_header_buf(
                        input,
                        &mut pos,
                        4,
                        eof,
                        "Zstandard マジックナンバーの途中で予期しない入力終端に達しました",
                    )? {
                        return Ok((pos, false));
                    }

                    let &[b0, b1, b2, b3] = self.header_buf.as_slice() else {
                        return Err(corrupt("マジックナンバーバッファ長が不正です"));
                    };
                    let magic = u32::from_le_bytes([b0, b1, b2, b3]);
                    self.header_buf.clear();

                    if magic == ZSTD_MAGIC {
                        self.state = FrameDecodeState::FrameHeaderDesc;
                    } else if (ZSTD_SKIPPABLE_MAGIC_MIN..=ZSTD_SKIPPABLE_MAGIC_MAX).contains(&magic)
                    {
                        self.state = FrameDecodeState::SkippableSize;
                    } else {
                        return Err(corrupt("不正な Zstandard マジックナンバーを検出しました"));
                    }
                }

                FrameDecodeState::SkippableSize => {
                    if !self.fill_header_buf(
                        input,
                        &mut pos,
                        4,
                        eof,
                        "Skippable フレームサイズ部の途中で予期しない入力終端に達しました",
                    )? {
                        return Ok((pos, false));
                    }
                    let &[b0, b1, b2, b3] = self.header_buf.as_slice() else {
                        return Err(corrupt("Skippable サイズバッファ長が不正です"));
                    };
                    self.skippable_remaining = u32::from_le_bytes([b0, b1, b2, b3]);
                    self.header_buf.clear();
                    if self.skippable_remaining == 0 {
                        self.frame_count = self.frame_count.saturating_add(1);
                        self.state = FrameDecodeState::BetweenFrames;
                    } else {
                        self.state = FrameDecodeState::SkippablePayload;
                    }
                }

                FrameDecodeState::SkippablePayload => {
                    let avail = input.len().saturating_sub(pos);
                    if avail == 0 {
                        if eof {
                            return Err(eof_err(
                                "Skippable フレームペイロードの途中で予期しない入力終端に達しました",
                            ));
                        }
                        return Ok((pos, false));
                    }
                    let skip = avail.min(self.skippable_remaining as usize);
                    pos = pos.saturating_add(skip);
                    self.skippable_remaining =
                        self.skippable_remaining.saturating_sub(skip as u32);
                    if self.skippable_remaining == 0 {
                        self.frame_count = self.frame_count.saturating_add(1);
                        self.state = FrameDecodeState::BetweenFrames;
                    }
                }

                FrameDecodeState::FrameHeaderDesc => {
                    let Some(&fhd) = input.get(pos) else {
                        if eof {
                            return Err(eof_err(
                                "Zstandard フレームヘッダ記述子の途中で予期しない入力終端に達しました",
                            ));
                        }
                        return Ok((pos, false));
                    };
                    pos = pos.saturating_add(1);

                    if (fhd & 0x18) != 0 {
                        return Err(corrupt(
                            "Frame_Header_Descriptor の予約ビットが非ゼロです",
                        ));
                    }

                    let single_segment = (fhd & 0x20) != 0;
                    let fcs_flag = (fhd >> 6) & 0x03;
                    let dict_id_flag = fhd & 0x03;

                    let win_desc_len = if single_segment { 0usize } else { 1usize };
                    let dict_id_len = match dict_id_flag {
                        0 => 0usize,
                        1 => 1usize,
                        2 => 2usize,
                        _ => 4usize,
                    };
                    let fcs_len = match (fcs_flag, single_segment) {
                        (0, false) => 0usize,
                        (0, true) => 1usize,
                        (1, _) => 2usize,
                        (2, _) => 4usize,
                        _ => 8usize,
                    };

                    let expected_len = 1usize
                        .saturating_add(win_desc_len)
                        .saturating_add(dict_id_len)
                        .saturating_add(fcs_len);
                    self.header_buf.clear();
                    self.header_buf.push(fhd);
                    self.state = FrameDecodeState::FrameHeaderRest { expected_len };
                }

                FrameDecodeState::FrameHeaderRest { expected_len } => {
                    if !self.fill_header_buf(
                        input,
                        &mut pos,
                        expected_len,
                        eof,
                        "Zstandard フレームヘッダの途中で予期しない入力終端に達しました",
                    )? {
                        return Ok((pos, false));
                    }
                    self.parse_and_init_frame()?;
                    self.state = FrameDecodeState::BlockHeader;
                }

                FrameDecodeState::BlockHeader => {
                    if !self.fill_header_buf(
                        input,
                        &mut pos,
                        3,
                        eof,
                        "Zstandard ブロックヘッダの途中で予期しない入力終端に達しました",
                    )? {
                        return Ok((pos, false));
                    }
                    let &[b0, b1, b2] = self.header_buf.as_slice() else {
                        return Err(corrupt("ブロックヘッダバッファ長が不正です"));
                    };
                    self.header_buf.clear();

                    let raw = u32::from_le_bytes([b0, b1, b2, 0]);
                    let last_block = (raw & 1) != 0;
                    let block_type = ((raw >> 1) & 3) as u8;
                    let block_size = (raw >> 3) as usize;

                    let Some(hdr) = self.frame_header else {
                        return Err(corrupt("フレームヘッダ未初期化状態でブロックを検出しました"));
                    };
                    if block_type == 3 {
                        return Err(corrupt("予約された Zstandard ブロック種別 (3) です"));
                    }
                    if block_size > hdr.max_block_size {
                        return Err(corrupt(
                            "ブロックサイズがフレームの最大ブロックサイズを超過しています",
                        ));
                    }

                    let payload_len = match block_type {
                        1 => 1usize,
                        _ => block_size,
                    };
                    self.state = FrameDecodeState::BlockPayload {
                        last_block,
                        block_type,
                        block_size,
                        payload_len,
                    };
                }

                FrameDecodeState::BlockPayload {
                    last_block,
                    block_type,
                    block_size,
                    payload_len,
                } => {
                    let direct_available =
                        self.header_buf.is_empty() && input.len().saturating_sub(pos) >= payload_len;

                    if direct_available {
                        let end = pos.saturating_add(payload_len);
                        let payload = input
                            .get(pos..end)
                            .ok_or_else(|| corrupt("ブロックペイロードスライス取得に失敗しました"))?;
                        pos = end;
                        self.execute_decoded_block(block_type, block_size, payload, output)?;
                    } else {
                        if !self.fill_header_buf(
                            input,
                            &mut pos,
                            payload_len,
                            eof,
                            "Zstandard ブロックペイロードの途中で予期しない入力終端に達しました",
                        )? {
                            return Ok((pos, false));
                        }
                        let mut owned_payload = core::mem::take(&mut self.header_buf);
                        let res = self.execute_decoded_block(
                            block_type,
                            block_size,
                            &owned_payload,
                            output,
                        );
                        owned_payload.clear();
                        self.header_buf = owned_payload;
                        res?;
                    }

                    let Some(hdr) = self.frame_header else {
                        return Err(corrupt("ブロック実行後にフレームヘッダが消失しました"));
                    };

                    if last_block {
                        if let Some(fcs) = hdr.frame_content_size {
                            if self.frame_decoded_bytes != fcs {
                                return Err(corrupt(
                                    "Zstandard フレームの展開サイズが Frame_Content_Size と一致しません",
                                ));
                            }
                        }
                        if hdr.content_checksum {
                            self.header_buf.clear();
                            self.state = FrameDecodeState::Checksum;
                        } else {
                            self.frame_count = self.frame_count.saturating_add(1);
                            self.frame_header = None;
                            self.state = FrameDecodeState::BetweenFrames;
                        }
                    } else {
                        self.state = FrameDecodeState::BlockHeader;
                    }
                }

                FrameDecodeState::Checksum => {
                    if !self.fill_header_buf(
                        input,
                        &mut pos,
                        4,
                        eof,
                        "Zstandard チェックサムの途中で予期しない入力終端に達しました",
                    )? {
                        return Ok((pos, false));
                    }
                    let &[b0, b1, b2, b3] = self.header_buf.as_slice() else {
                        return Err(corrupt("チェックサムバッファ長が不正です"));
                    };
                    self.header_buf.clear();

                    let expected = u32::from_le_bytes([b0, b1, b2, b3]);
                    let actual = self.xxh64.current_hash_u64() as u32;
                    if expected != actual {
                        return Err(CompressionError::new(
                            CompressionErrorKind::ChecksumMismatch,
                            "Zstandard フレームの xxHash64 チェックサムが一致しません",
                        ));
                    }

                    self.frame_count = self.frame_count.saturating_add(1);
                    self.frame_header = None;
                    self.state = FrameDecodeState::BetweenFrames;
                }

                FrameDecodeState::Finished => {
                    return Ok((pos, true));
                }
            }
        }
    }

    fn fill_header_buf(
        &mut self,
        input: &[u8],
        pos: &mut usize,
        target_len: usize,
        eof: bool,
        eof_msg: &'static str,
    ) -> CompressionResult<bool> {
        while self.header_buf.len() < target_len {
            let avail = input.get(*pos..).unwrap_or(&[]);
            if avail.is_empty() {
                if eof {
                    return Err(eof_err(eof_msg));
                }
                return Ok(false);
            }
            let need = target_len.saturating_sub(self.header_buf.len());
            let take = need.min(avail.len());
            if let Some(chunk) = avail.get(..take) {
                self.header_buf.extend_from_slice(chunk);
            }
            *pos = pos.saturating_add(take);
        }
        Ok(true)
    }

    fn parse_and_init_frame(&mut self) -> CompressionResult<()> {
        let Some(&fhd) = self.header_buf.first() else {
            return Err(corrupt("フレームヘッダ記述子が欠落しています"));
        };
        let single_segment = (fhd & 0x20) != 0;
        let content_checksum = (fhd & 0x04) != 0;
        let fcs_flag = (fhd >> 6) & 0x03;
        let dict_id_flag = fhd & 0x03;

        let mut cursor = 1usize;
        let win_desc = if single_segment {
            0u8
        } else {
            let Some(&wd) = self.header_buf.get(cursor) else {
                return Err(corrupt("Window_Descriptor が欠落しています"));
            };
            cursor = cursor.saturating_add(1);
            wd
        };

        let dict_id = match dict_id_flag {
            0 => 0u32,
            1 => {
                let Some(&b) = self.header_buf.get(cursor) else {
                    return Err(corrupt("Dictionary_ID (1B) が欠落しています"));
                };
                cursor = cursor.saturating_add(1);
                u32::from(b)
            }
            2 => {
                let Some(bytes) = self.header_buf.get(cursor..cursor.saturating_add(2)) else {
                    return Err(corrupt("Dictionary_ID (2B) が欠落しています"));
                };
                let &[b0, b1] = bytes else {
                    return Err(corrupt("Dictionary_ID (2B) 解析に失敗しました"));
                };
                cursor = cursor.saturating_add(2);
                u32::from(u16::from_le_bytes([b0, b1]))
            }
            _ => {
                let Some(bytes) = self.header_buf.get(cursor..cursor.saturating_add(4)) else {
                    return Err(corrupt("Dictionary_ID (4B) が欠落しています"));
                };
                let &[b0, b1, b2, b3] = bytes else {
                    return Err(corrupt("Dictionary_ID (4B) 解析に失敗しました"));
                };
                cursor = cursor.saturating_add(4);
                u32::from_le_bytes([b0, b1, b2, b3])
            }
        };

        let frame_content_size = match (fcs_flag, single_segment) {
            (0, false) => None,
            (0, true) => {
                let Some(&b) = self.header_buf.get(cursor) else {
                    return Err(corrupt("Frame_Content_Size (1B) が欠落しています"));
                };
                Some(u64::from(b))
            }
            (1, _) => {
                let Some(bytes) = self.header_buf.get(cursor..cursor.saturating_add(2)) else {
                    return Err(corrupt("Frame_Content_Size (2B) が欠落しています"));
                };
                let &[b0, b1] = bytes else {
                    return Err(corrupt("Frame_Content_Size (2B) 解析に失敗しました"));
                };
                Some(u64::from(u16::from_le_bytes([b0, b1])).saturating_add(256))
            }
            (2, _) => {
                let Some(bytes) = self.header_buf.get(cursor..cursor.saturating_add(4)) else {
                    return Err(corrupt("Frame_Content_Size (4B) が欠落しています"));
                };
                let &[b0, b1, b2, b3] = bytes else {
                    return Err(corrupt("Frame_Content_Size (4B) 解析に失敗しました"));
                };
                Some(u64::from(u32::from_le_bytes([b0, b1, b2, b3])))
            }
            _ => {
                let Some(bytes) = self.header_buf.get(cursor..cursor.saturating_add(8)) else {
                    return Err(corrupt("Frame_Content_Size (8B) が欠落しています"));
                };
                let &[b0, b1, b2, b3, b4, b5, b6, b7] = bytes else {
                    return Err(corrupt("Frame_Content_Size (8B) 解析に失敗しました"));
                };
                Some(u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
            }
        };

        let window_size: u64 = if single_segment {
            frame_content_size
                .ok_or_else(|| corrupt("Single_Segment フレームに Frame_Content_Size がありません"))?
        } else {
            let exponent = win_desc >> 3;
            let mantissa = u64::from(win_desc & 0x07);
            let window_base = 1u64 << (10u8.saturating_add(exponent));
            window_base.saturating_add((window_base >> 3).saturating_mul(mantissa))
        };

        if window_size > self.options.max_window_size as u64 {
            return Err(CompressionError::new(
                CompressionErrorKind::WindowLimitExceeded,
                "Zstandard フレームの要求ウィンドウサイズが上限を超過しています",
            ));
        }

        let window_size_usize = usize::try_from(window_size).map_err(|_| {
            CompressionError::new(
                CompressionErrorKind::WindowLimitExceeded,
                "Zstandard フレームの要求ウィンドウサイズがアドレス空間を超過しています",
            )
        })?;

        let window_log = if window_size <= 1024 {
            MIN_WINDOW_LOG
        } else {
            let ceil_log = 64u32.saturating_sub(window_size.saturating_sub(1).leading_zeros()) as u8;
            if ceil_log > MAX_WINDOW_LOG {
                return Err(CompressionError::new(
                    CompressionErrorKind::WindowLimitExceeded,
                    "Zstandard フレームのウィンドウログが上限 30 を超過しています",
                ));
            }
            ceil_log.max(MIN_WINDOW_LOG)
        };

        if dict_id != 0 && (self.dict_id == 0 || dict_id != self.dict_id) {
            return Err(CompressionError::new(
                CompressionErrorKind::DictionaryMismatch,
                "Zstandard フレームが要求する辞書 ID が一致しません",
            ));
        }

        let has_prefix = !self.dict_content.is_empty() && (dict_id != 0 || self.dict_id == 0);
        let ring_log = if has_prefix {
            let target = window_size.saturating_add(self.dict_content.len() as u64);
            if target <= 1024 {
                MIN_WINDOW_LOG
            } else {
                (64u32.saturating_sub(target.saturating_sub(1).leading_zeros()) as u8)
                    .clamp(MIN_WINDOW_LOG, MAX_WINDOW_LOG)
            }
        } else {
            window_log
        };

        let initial_cap = window_size_usize.min(INITIAL_WINDOW_ALLOC_CAP).max(64);
        let mut window = RingWindow::create(ring_log, initial_cap)?;
        if has_prefix {
            window.set_prefix(&self.dict_content);
        }

        let (init_huff, init_fse, init_rep) = if dict_id != 0 {
            (
                self.dict_huff.as_ref(),
                self.dict_fse.as_ref(),
                self.dict_rep,
            )
        } else {
            (None, None, None)
        };
        self.block_ctx.reset_for_frame(init_huff, init_fse, init_rep);

        let max_block_size = window_size_usize.min(MAX_BLOCK_SIZE_LIMIT);
        let max_window_distance = if has_prefix {
            window_size_usize.saturating_add(self.dict_content.len())
        } else {
            window_size_usize
        };

        self.window = Some(window);
        self.frame_header = Some(FrameHeader {
            max_block_size,
            max_window_distance,
            frame_content_size,
            content_checksum,
        });
        self.xxh64.reset();
        self.frame_decoded_bytes = 0;
        self.header_buf.clear();
        Ok(())
    }

    fn execute_decoded_block(
        &mut self,
        block_type: u8,
        block_size: usize,
        payload: &[u8],
        output: &mut Vec<u8>,
    ) -> CompressionResult<()> {
        let Some(hdr) = self.frame_header else {
            return Err(corrupt("フレームヘッダが初期化されていません"));
        };
        let Some(window) = self.window.as_mut() else {
            return Err(corrupt("リングウィンドウが初期化されていません"));
        };

        let out_start = output.len();
        self.block_ctx.decode_block(
            block_type,
            block_size,
            payload,
            window,
            hdr.max_block_size,
            hdr.max_window_distance,
            output,
        )?;

        let produced = output.get(out_start..).unwrap_or(&[]);
        let produced_len = produced.len() as u64;
        self.frame_decoded_bytes = self.frame_decoded_bytes.saturating_add(produced_len);
        self.total_decoded_bytes = self.total_decoded_bytes.saturating_add(produced_len);

        if let Some(max_out) = self.options.max_output_size {
            if self.total_decoded_bytes > max_out {
                return Err(CompressionError::new(
                    CompressionErrorKind::QuotaExceeded,
                    "Zstandard 展開総出力サイズが上限を超過しました",
                ));
            }
        }
        if let Some(fcs) = hdr.frame_content_size {
            if self.frame_decoded_bytes > fcs {
                return Err(corrupt(
                    "Zstandard フレームの展開サイズが Frame_Content_Size を超過しました",
                ));
            }
        }
        if hdr.content_checksum {
            self.xxh64.update(produced);
        }
        Ok(())
    }
}

impl SansIoDecoder for ZstdDecoder {
    fn decode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        eof: bool,
    ) -> CompressionResult<(usize, bool)> {
        self.decode_step(input, output, eof)
    }
}

/// RFC 8878 Zstandard バイト列（連結マルチフレーム対応）を一括展開します。
pub fn zstd_decompress(data: &[u8]) -> CompressionResult<Vec<u8>> {
    let mut decoder = ZstdDecoder::new();
    let mut out = Vec::new();
    let mut offset = 0usize;
    loop {
        let remaining = data.get(offset..).unwrap_or(&[]);
        let (consumed, finished) = decoder.decode_step(remaining, &mut out, true)?;
        offset = offset.saturating_add(consumed);
        if finished {
            return Ok(out);
        }
        if consumed == 0 {
            return Err(eof_err(
                "Zstandard ストリームの終端に到達する前にデータが終わりました",
            ));
        }
    }
}
