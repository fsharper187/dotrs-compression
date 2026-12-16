use alloc::vec::Vec;
use dotrs::System::IO::{AsyncRead, AsyncWrite, IoResult, Read, Write};

use crate::common::{
    CompressionError, CompressionErrorKind, CompressionLevel, CompressionMode, CompressionResult,
    DecodeDriver, EncodeDriver, FlushMode, StreamEngine, finish_async_engine, finish_sync_engine,
    flush_async_engine, flush_sync_engine, read_async_engine, read_sync_engine, write_async_engine,
    write_sync_engine,
};

use super::codec::{GZipDecoder, GZipEncoder};
use super::header::GZipHeader;

/// RFC 1952 GZip コンテナ（マルチメンバー対応）の同期・非同期圧縮/展開ストリーム
#[derive(Debug)]
pub struct GZipStream<S> {
    inner: S,
    engine: StreamEngine<GZipDecoder, GZipEncoder>,
}

impl<S> GZipStream<S> {
    /// 指定した動作モード（展開または標準レベルの圧縮）で `GZipStream` を生成します。
    pub fn new(inner: S, mode: CompressionMode) -> Self {
        let engine = match mode {
            CompressionMode::Decompress => StreamEngine::Decode {
                codec: GZipDecoder::new(),
                driver: DecodeDriver::new(),
            },
            CompressionMode::Compress => StreamEngine::Encode {
                codec: GZipEncoder::new(CompressionLevel::Optimal),
                driver: EncodeDriver::new(),
            },
        };
        Self { inner, engine }
    }

    /// 指定した圧縮レベルで圧縮モードの `GZipStream` を生成します。
    pub fn with_level(inner: S, level: CompressionLevel) -> Self {
        Self {
            inner,
            engine: StreamEngine::Encode {
                codec: GZipEncoder::new(level),
                driver: EncodeDriver::new(),
            },
        }
    }

    /// 指定した圧縮レベルと `GZipHeader` メタデータで圧縮モードの `GZipStream` を生成します。
    pub fn with_header(inner: S, level: CompressionLevel, header: GZipHeader) -> Self {
        Self {
            inner,
            engine: StreamEngine::Encode {
                codec: GZipEncoder::with_header(level, header),
                driver: EncodeDriver::new(),
            },
        }
    }

    /// 解析済み（または設定済み）の `GZipHeader` 参照を返します。
    pub fn header(&self) -> Option<&GZipHeader> {
        match &self.engine {
            StreamEngine::Decode { codec, .. } => codec.header(),
            StreamEngine::Encode { codec, .. } => Some(codec.header()),
        }
    }

    /// ストリームを消費して内部のストリーム `S` を取り出します。
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// 内部ストリームへの不変参照を返します。
    pub const fn get_ref(&self) -> &S {
        &self.inner
    }

    /// 内部ストリームへの可変参照を返します。
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: Write> GZipStream<S> {
    /// 圧縮終端ブロックと GZip トレーラー（CRC32 + ISIZE）を書き出してフラッシュし、内部ストリームを返します。
    pub fn finish(mut self) -> CompressionResult<S> {
        finish_sync_engine(
            &mut self.inner,
            &mut self.engine,
            "展開モードの GZipStream に対して finish を呼び出すことはできません",
        )?;
        Ok(self.inner)
    }
}

impl<S: AsyncWrite> GZipStream<S> {
    /// 圧縮終端ブロックと GZip トレーラー（CRC32 + ISIZE）を非同期で書き出してフラッシュし、内部ストリームを返します。
    pub async fn finish_async(mut self) -> CompressionResult<S> {
        finish_async_engine(
            &mut self.inner,
            &mut self.engine,
            "展開モードの GZipStream に対して finish_async を呼び出すことはできません",
        )
        .await?;
        Ok(self.inner)
    }
}

impl<S: Read> Read for GZipStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        read_sync_engine(&mut self.inner, &mut self.engine, buf)
    }
}

impl<S: Write> Write for GZipStream<S> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        write_sync_engine(&mut self.inner, &mut self.engine, buf)
    }

    fn flush(&mut self) -> IoResult<()> {
        flush_sync_engine(&mut self.inner, &mut self.engine, false)
    }
}

impl<S: AsyncRead> AsyncRead for GZipStream<S> {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        read_async_engine(&mut self.inner, &mut self.engine, buf).await
    }
}

impl<S: AsyncWrite> AsyncWrite for GZipStream<S> {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        write_async_engine(&mut self.inner, &mut self.engine, buf).await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        flush_async_engine(&mut self.inner, &mut self.engine, false).await
    }
}

/// バイト列全体を RFC 1952 GZip 形式で一括圧縮します。
pub fn gzip_compress(data: &[u8], level: CompressionLevel) -> CompressionResult<Vec<u8>> {
    let mut encoder = GZipEncoder::new(level);
    let mut out = Vec::with_capacity(data.len() / 2 + 24);
    let (consumed, finished) = encoder.encode_step(data, &mut out, FlushMode::Finish)?;
    if !finished || consumed != data.len() {
        return Err(CompressionError::new(
            CompressionErrorKind::CorruptData,
            "GZip 一括圧縮が入力末尾まで完了しませんでした",
        ));
    }
    Ok(out)
}

/// RFC 1952 GZip バイト列（連結マルチメンバー対応）を一括展開し、`Crc32` および `ISIZE` を検証します。
pub fn gzip_decompress(data: &[u8]) -> CompressionResult<Vec<u8>> {
    let mut decoder = GZipDecoder::new();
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
            return Err(CompressionError::new(
                CompressionErrorKind::UnexpectedEof,
                "GZip ストリームの終端に到達する前にデータが終わりました",
            ));
        }
    }
}
