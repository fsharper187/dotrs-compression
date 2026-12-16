#[cfg(any(feature = "gzip", feature = "deflate", feature = "zstd"))]
use alloc::boxed::Box;
#[cfg(any(feature = "gzip", feature = "deflate", feature = "zstd"))]
use alloc::vec;
#[cfg(any(feature = "gzip", feature = "deflate", feature = "zstd"))]
use alloc::vec::Vec;

#[cfg(any(feature = "gzip", feature = "deflate", feature = "zstd"))]
use dotrs::System::IO::{IoError, IoErrorKind, IoResult};
#[cfg(any(feature = "gzip", feature = "deflate", feature = "zstd"))]
use dotrs::System::Net::Http::ContentDecoder;
use dotrs::System::Net::Http::{HttpClientBuilder, HttpResult};

#[cfg(any(feature = "gzip", feature = "deflate", feature = "zstd"))]
use crate::common::SansIoDecoder;
#[cfg(feature = "deflate")]
use crate::common::{CompressionError, CompressionErrorKind};
#[cfg(feature = "deflate")]
use crate::deflate::{DeflateDecoder, ZLibDecoder};
#[cfg(feature = "gzip")]
use crate::gzip::GZipDecoder;
#[cfg(feature = "zstd")]
use crate::zstd::ZstdDecoder;

#[cfg(any(feature = "gzip", feature = "deflate", feature = "zstd"))]
fn drive_sans_io_decode_comp<D: SansIoDecoder>(
    decoder: &mut D,
    finished: &mut bool,
    input: &[u8],
    output: &mut Vec<u8>,
    eof: bool,
) -> Result<usize, crate::common::CompressionError> {
    if *finished {
        if input.is_empty() && eof {
            return Ok(0);
        }
        if !input.is_empty() {
            return Err(crate::common::CompressionError::new(
                crate::common::CompressionErrorKind::CorruptData,
                "圧縮ストリーム終端の後に余分なデータが存在します",
            ));
        }
        return Ok(0);
    }

    let mut total_consumed = 0usize;
    loop {
        let remaining = input.get(total_consumed..).unwrap_or(&[]);
        let out_before = output.len();
        let (consumed, done) = decoder.decode_chunk(remaining, output, eof)?;
        if consumed > remaining.len() {
            return Err(crate::common::CompressionError::new(
                crate::common::CompressionErrorKind::CorruptData,
                "デコーダが入力長を超える消費バイト数を返しました",
            ));
        }
        total_consumed = total_consumed.saturating_add(consumed);
        if done {
            *finished = true;
            if total_consumed < input.len() {
                return Err(crate::common::CompressionError::new(
                    crate::common::CompressionErrorKind::CorruptData,
                    "圧縮ストリーム終端の後に余分なデータが存在します",
                ));
            }
            return Ok(total_consumed);
        }

        let produced = output.len().saturating_sub(out_before);
        if total_consumed >= input.len() || (consumed == 0 && produced == 0) {
            if eof && total_consumed >= input.len() && consumed == 0 && produced == 0 {
                return Err(crate::common::CompressionError::new(
                    crate::common::CompressionErrorKind::UnexpectedEof,
                    "圧縮データの終端が途中で途切れています",
                ));
            }
            return Ok(total_consumed);
        }
    }
}

#[cfg(any(feature = "gzip", feature = "deflate", feature = "zstd"))]
fn drive_sans_io_decode<D: SansIoDecoder>(
    decoder: &mut D,
    finished: &mut bool,
    input: &[u8],
    output: &mut Vec<u8>,
    eof: bool,
) -> IoResult<usize> {
    drive_sans_io_decode_comp(decoder, finished, input, output, eof).map_err(IoError::from)
}

/// `Content-Encoding: gzip` 用の `HttpClient` ストリーミングデコーダ
#[cfg(feature = "gzip")]
#[derive(Clone, Debug)]
pub struct GZipContentDecoder {
    decoder: GZipDecoder,
    finished: bool,
}

#[cfg(feature = "gzip")]
impl GZipContentDecoder {
    /// 初期状態の `GZipContentDecoder` を生成します。
    pub fn new() -> Self {
        Self {
            decoder: GZipDecoder::new(),
            finished: false,
        }
    }
}

#[cfg(feature = "gzip")]
impl Default for GZipContentDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "gzip")]
impl ContentDecoder for GZipContentDecoder {
    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, eof: bool) -> IoResult<usize> {
        drive_sans_io_decode(&mut self.decoder, &mut self.finished, input, output, eof)
    }
}

/// RFC 1950 ZLib コンテナ専用の `HttpClient` ストリーミングデコーダ
#[cfg(feature = "deflate")]
#[derive(Clone, Debug)]
pub struct ZLibContentDecoder {
    decoder: ZLibDecoder,
    finished: bool,
}

#[cfg(feature = "deflate")]
impl ZLibContentDecoder {
    /// 初期状態の `ZLibContentDecoder` を生成します。
    pub fn new() -> Self {
        Self {
            decoder: ZLibDecoder::new(),
            finished: false,
        }
    }
}

#[cfg(feature = "deflate")]
impl Default for ZLibContentDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "deflate")]
impl ContentDecoder for ZLibContentDecoder {
    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, eof: bool) -> IoResult<usize> {
        drive_sans_io_decode(&mut self.decoder, &mut self.finished, input, output, eof)
    }
}

#[cfg(feature = "deflate")]
fn is_zlib_header(cmf: u8, flg: u8) -> bool {
    (cmf & 0x0F) == 8 && (cmf >> 4) <= 7 && ((u16::from(cmf) << 8) | u16::from(flg)) % 31 == 0
}

#[cfg(feature = "deflate")]
#[derive(Clone, Debug)]
enum DeflateProbeMode {
    ProbeEmpty,
    ProbeOne {
        first: u8,
    },
    ZLibWithFallback {
        decoder: ZLibDecoder,
        replay: Vec<u8>,
    },
    ZLib(ZLibDecoder),
    Raw(DeflateDecoder),
}

/// RFC 9110 `Content-Encoding: deflate`（ZLib ラッパー / Raw Deflate 両互換）の自動判別デコーダ
#[cfg(feature = "deflate")]
#[derive(Clone, Debug)]
pub struct DeflateContentDecoder {
    mode: DeflateProbeMode,
    finished: bool,
}

#[cfg(feature = "deflate")]
impl DeflateContentDecoder {
    /// 初期状態の `DeflateContentDecoder` を生成します。
    pub fn new() -> Self {
        Self {
            mode: DeflateProbeMode::ProbeEmpty,
            finished: false,
        }
    }

    fn step_zlib_with_fallback(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        eof: bool,
    ) -> Result<usize, CompressionError> {
        let out_before = output.len();
        let DeflateProbeMode::ZLibWithFallback {
            mut decoder,
            mut replay,
        } = core::mem::replace(&mut self.mode, DeflateProbeMode::ProbeEmpty)
        else {
            return Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "DeflateContentDecoder の内部状態が不正です",
            ));
        };

        match drive_sans_io_decode_comp(&mut decoder, &mut self.finished, input, output, eof) {
            Ok(consumed) => {
                if self.finished || output.len() > out_before {
                    self.mode = DeflateProbeMode::ZLib(decoder);
                } else if replay.len().saturating_add(consumed) <= 512 {
                    if let Some(used) = input.get(..consumed) {
                        replay.extend_from_slice(used);
                    }
                    self.mode = DeflateProbeMode::ZLibWithFallback { decoder, replay };
                } else {
                    self.mode = DeflateProbeMode::ZLib(decoder);
                }
                Ok(consumed)
            }
            Err(err) => {
                if err.kind() == CompressionErrorKind::ChecksumMismatch {
                    self.mode = DeflateProbeMode::ZLib(decoder);
                    return Err(err);
                }
                output.truncate(out_before);
                self.finished = false;
                let mut raw = DeflateDecoder::new();
                if !replay.is_empty() {
                    let mut replay_done = false;
                    let replay_consumed = drive_sans_io_decode_comp(
                        &mut raw,
                        &mut replay_done,
                        &replay,
                        output,
                        false,
                    )?;
                    if replay_consumed != replay.len() || (replay_done && !input.is_empty()) {
                        self.mode = DeflateProbeMode::Raw(raw);
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "Deflate フォールバック再生中に不正データを検出しました",
                        ));
                    }
                    if replay_done {
                        self.finished = true;
                        self.mode = DeflateProbeMode::Raw(raw);
                        return Ok(0);
                    }
                }
                let res =
                    drive_sans_io_decode_comp(&mut raw, &mut self.finished, input, output, eof);
                self.mode = DeflateProbeMode::Raw(raw);
                res
            }
        }
    }
}

#[cfg(feature = "deflate")]
impl Default for DeflateContentDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "deflate")]
impl ContentDecoder for DeflateContentDecoder {
    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, eof: bool) -> IoResult<usize> {
        if self.finished {
            if input.is_empty() && eof {
                return Ok(0);
            }
            if !input.is_empty() {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "圧縮ストリーム終端の後に余分なデータが存在します",
                ));
            }
            return Ok(0);
        }

        let current_mode = core::mem::replace(&mut self.mode, DeflateProbeMode::ProbeEmpty);
        match current_mode {
            DeflateProbeMode::ZLib(mut dec) => {
                let res = drive_sans_io_decode(&mut dec, &mut self.finished, input, output, eof);
                self.mode = DeflateProbeMode::ZLib(dec);
                res
            }
            DeflateProbeMode::Raw(mut dec) => {
                let res = drive_sans_io_decode(&mut dec, &mut self.finished, input, output, eof);
                self.mode = DeflateProbeMode::Raw(dec);
                res
            }
            DeflateProbeMode::ZLibWithFallback { decoder, replay } => {
                self.mode = DeflateProbeMode::ZLibWithFallback { decoder, replay };
                self.step_zlib_with_fallback(input, output, eof)
                    .map_err(IoError::from)
            }
            DeflateProbeMode::ProbeEmpty => {
                if input.is_empty() {
                    if !eof {
                        return Ok(0);
                    }
                    let mut raw = DeflateDecoder::new();
                    let res = drive_sans_io_decode(&mut raw, &mut self.finished, input, output, true);
                    self.mode = DeflateProbeMode::Raw(raw);
                    return res;
                }
                if input.len() == 1 {
                    let Some(&first) = input.first() else {
                        return Ok(0);
                    };
                    if !eof {
                        self.mode = DeflateProbeMode::ProbeOne { first };
                        return Ok(1);
                    }
                    let mut raw = DeflateDecoder::new();
                    let res = drive_sans_io_decode(&mut raw, &mut self.finished, input, output, true);
                    self.mode = DeflateProbeMode::Raw(raw);
                    return res;
                }

                let (Some(&cmf), Some(&flg)) = (input.first(), input.get(1)) else {
                    return Ok(0);
                };
                if is_zlib_header(cmf, flg) {
                    self.mode = DeflateProbeMode::ZLibWithFallback {
                        decoder: ZLibDecoder::new(),
                        replay: Vec::new(),
                    };
                    self.step_zlib_with_fallback(input, output, eof)
                        .map_err(IoError::from)
                } else {
                    let mut raw = DeflateDecoder::new();
                    let res =
                        drive_sans_io_decode(&mut raw, &mut self.finished, input, output, eof);
                    self.mode = DeflateProbeMode::Raw(raw);
                    res
                }
            }
            DeflateProbeMode::ProbeOne { first } => {
                if input.is_empty() {
                    if !eof {
                        self.mode = DeflateProbeMode::ProbeOne { first };
                        return Ok(0);
                    }
                    let mut raw = DeflateDecoder::new();
                    let res = drive_sans_io_decode(
                        &mut raw,
                        &mut self.finished,
                        &[first],
                        output,
                        true,
                    );
                    self.mode = DeflateProbeMode::Raw(raw);
                    return res.map(|_| 0);
                }

                let Some(&second) = input.first() else {
                    self.mode = DeflateProbeMode::ProbeOne { first };
                    return Ok(0);
                };
                if is_zlib_header(first, second) {
                    let mut zdec = ZLibDecoder::new();
                    let mut dummy_done = false;
                    let _ = drive_sans_io_decode(
                        &mut zdec,
                        &mut dummy_done,
                        &[first],
                        output,
                        false,
                    )?;
                    self.mode = DeflateProbeMode::ZLibWithFallback {
                        decoder: zdec,
                        replay: vec![first],
                    };
                    self.step_zlib_with_fallback(input, output, eof)
                        .map_err(IoError::from)
                } else {
                    let mut raw = DeflateDecoder::new();
                    let mut dummy_done = false;
                    let _ = drive_sans_io_decode(
                        &mut raw,
                        &mut dummy_done,
                        &[first],
                        output,
                        false,
                    )?;
                    if dummy_done {
                        self.mode = DeflateProbeMode::Raw(raw);
                        return Err(IoError::new(
                            IoErrorKind::InvalidData,
                            "圧縮ストリーム終端の後に余分なデータが存在します",
                        ));
                    }
                    let res =
                        drive_sans_io_decode(&mut raw, &mut self.finished, input, output, eof);
                    self.mode = DeflateProbeMode::Raw(raw);
                    res
                }
            }
        }
    }
}

/// `Content-Encoding: zstd` 用の `HttpClient` ストリーミングデコーダ
#[cfg(feature = "zstd")]
#[derive(Clone, Debug)]
pub struct ZstandardContentDecoder {
    decoder: ZstdDecoder,
    finished: bool,
}

#[cfg(feature = "zstd")]
impl ZstandardContentDecoder {
    /// 初期状態の `ZstandardContentDecoder` を生成します。
    pub fn new() -> Self {
        Self {
            decoder: ZstdDecoder::new(),
            finished: false,
        }
    }
}

#[cfg(feature = "zstd")]
impl Default for ZstandardContentDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "zstd")]
impl ContentDecoder for ZstandardContentDecoder {
    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, eof: bool) -> IoResult<usize> {
        drive_sans_io_decode(&mut self.decoder, &mut self.finished, input, output, eof)
    }
}

/// 有効化されている圧縮フィーチャに応じた全 `ContentDecoder` を `"gzip"`, `"deflate"`, `"zstd"` の順で登録します。
pub fn register_all_decoders(
    #[allow(unused_mut)] mut builder: HttpClientBuilder,
) -> HttpResult<HttpClientBuilder> {
    #[cfg(feature = "gzip")]
    {
        builder = builder.register_content_decoder("gzip", || {
            Ok(Box::new(GZipContentDecoder::new()))
        })?;
    }
    #[cfg(feature = "deflate")]
    {
        builder = builder.register_content_decoder("deflate", || {
            Ok(Box::new(DeflateContentDecoder::new()))
        })?;
    }
    #[cfg(feature = "zstd")]
    {
        builder = builder.register_content_decoder("zstd", || {
            Ok(Box::new(ZstandardContentDecoder::new()))
        })?;
    }
    Ok(builder)
}

/// `HttpClientBuilder` へ `dotrs-compression` 標準の圧縮デコーダ群を一括登録する拡張トレイト
pub trait HttpClientBuilderCompressionExt {
    /// 有効な圧縮コーデック（`"gzip"`, `"deflate"`, `"zstd"`）を一括登録します。
    fn register_compression_decoders(self) -> HttpResult<HttpClientBuilder>;
}

impl HttpClientBuilderCompressionExt for HttpClientBuilder {
    fn register_compression_decoders(self) -> HttpResult<HttpClientBuilder> {
        register_all_decoders(self)
    }
}
