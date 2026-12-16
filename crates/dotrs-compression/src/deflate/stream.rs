use dotrs::System::IO::{AsyncRead, AsyncWrite, IoResult, Read, Write};

use crate::common::{
    CompressionLevel, CompressionMode, CompressionResult, DecodeDriver, EncodeDriver, StreamEngine,
    finish_async_engine, finish_sync_engine, flush_async_engine, flush_sync_engine,
    read_async_engine, read_sync_engine, write_async_engine, write_sync_engine,
};

use super::deflate_enc::DeflateEncoder;
use super::inflate::DeflateDecoder;
use super::zlib::{ZLibDecoder, ZLibEncoder};

/// 生 Deflate (RFC 1951) の同期・非同期圧縮/展開ストリーム
#[derive(Debug)]
pub struct DeflateStream<S> {
    inner: S,
    engine: StreamEngine<DeflateDecoder, DeflateEncoder>,
}

impl<S> DeflateStream<S> {
    /// 指定した動作モード（展開または標準レベルの圧縮）で `DeflateStream` を生成します。
    pub fn new(inner: S, mode: CompressionMode) -> Self {
        let engine = match mode {
            CompressionMode::Decompress => StreamEngine::Decode {
                codec: DeflateDecoder::new(),
                driver: DecodeDriver::new(),
            },
            CompressionMode::Compress => StreamEngine::Encode {
                codec: DeflateEncoder::new(CompressionLevel::Optimal),
                driver: EncodeDriver::new(),
            },
        };
        Self { inner, engine }
    }

    /// 指定した圧縮レベルで圧縮モードの `DeflateStream` を生成します。
    pub fn with_level(inner: S, level: CompressionLevel) -> Self {
        Self {
            inner,
            engine: StreamEngine::Encode {
                codec: DeflateEncoder::new(level),
                driver: EncodeDriver::new(),
            },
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

impl<S: Write> DeflateStream<S> {
    /// 圧縮終端ブロック（`BFINAL=1`）を書き出してフラッシュし、内部ストリームを返します。
    pub fn finish(mut self) -> CompressionResult<S> {
        finish_sync_engine(
            &mut self.inner,
            &mut self.engine,
            "展開モードの DeflateStream に対して finish を呼び出すことはできません",
        )?;
        Ok(self.inner)
    }
}

impl<S: AsyncWrite> DeflateStream<S> {
    /// 圧縮終端ブロック（`BFINAL=1`）を非同期で書き出してフラッシュし、内部ストリームを返します。
    pub async fn finish_async(mut self) -> CompressionResult<S> {
        finish_async_engine(
            &mut self.inner,
            &mut self.engine,
            "展開モードの DeflateStream に対して finish_async を呼び出すことはできません",
        )
        .await?;
        Ok(self.inner)
    }
}

impl<S: Read> Read for DeflateStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        read_sync_engine(&mut self.inner, &mut self.engine, buf)
    }
}

impl<S: Write> Write for DeflateStream<S> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        write_sync_engine(&mut self.inner, &mut self.engine, buf)
    }

    fn flush(&mut self) -> IoResult<()> {
        flush_sync_engine(&mut self.inner, &mut self.engine, false)
    }
}

impl<S: AsyncRead> AsyncRead for DeflateStream<S> {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        read_async_engine(&mut self.inner, &mut self.engine, buf).await
    }
}

impl<S: AsyncWrite> AsyncWrite for DeflateStream<S> {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        write_async_engine(&mut self.inner, &mut self.engine, buf).await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        flush_async_engine(&mut self.inner, &mut self.engine, false).await
    }
}

/// RFC 1950 ZLib コンテナの同期・非同期圧縮/展開ストリーム
#[derive(Debug)]
pub struct ZLibStream<S> {
    inner: S,
    engine: StreamEngine<ZLibDecoder, ZLibEncoder>,
}

impl<S> ZLibStream<S> {
    /// 指定した動作モード（展開または標準レベルの圧縮）で `ZLibStream` を生成します。
    pub fn new(inner: S, mode: CompressionMode) -> Self {
        let engine = match mode {
            CompressionMode::Decompress => StreamEngine::Decode {
                codec: ZLibDecoder::new(),
                driver: DecodeDriver::new(),
            },
            CompressionMode::Compress => StreamEngine::Encode {
                codec: ZLibEncoder::new(CompressionLevel::Optimal),
                driver: EncodeDriver::new(),
            },
        };
        Self { inner, engine }
    }

    /// 指定した圧縮レベルで圧縮モードの `ZLibStream` を生成します。
    pub fn with_level(inner: S, level: CompressionLevel) -> Self {
        Self {
            inner,
            engine: StreamEngine::Encode {
                codec: ZLibEncoder::new(level),
                driver: EncodeDriver::new(),
            },
        }
    }

    /// 事前定義辞書（RFC 1950 `FDICT`）を指定した展開モードの `ZLibStream` を生成します。
    pub fn with_dictionary(inner: S, dict: &[u8]) -> Self {
        Self {
            inner,
            engine: StreamEngine::Decode {
                codec: ZLibDecoder::with_dictionary(dict),
                driver: DecodeDriver::new(),
            },
        }
    }

    /// 現時点までに処理したデータの累計 Adler-32 チェックサム値を返します。
    pub fn adler32(&self) -> u32 {
        match &self.engine {
            StreamEngine::Decode { codec, .. } => codec.adler32(),
            StreamEngine::Encode { codec, .. } => codec.adler32(),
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

impl<S: Write> ZLibStream<S> {
    /// 圧縮終端ブロックと Adler-32 トレーラーを書き出してフラッシュし、内部ストリームを返します。
    pub fn finish(mut self) -> CompressionResult<S> {
        finish_sync_engine(
            &mut self.inner,
            &mut self.engine,
            "展開モードの ZLibStream に対して finish を呼び出すことはできません",
        )?;
        Ok(self.inner)
    }
}

impl<S: AsyncWrite> ZLibStream<S> {
    /// 圧縮終端ブロックと Adler-32 トレーラーを非同期で書き出してフラッシュし、内部ストリームを返します。
    pub async fn finish_async(mut self) -> CompressionResult<S> {
        finish_async_engine(
            &mut self.inner,
            &mut self.engine,
            "展開モードの ZLibStream に対して finish_async を呼び出すことはできません",
        )
        .await?;
        Ok(self.inner)
    }
}

impl<S: Read> Read for ZLibStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        read_sync_engine(&mut self.inner, &mut self.engine, buf)
    }
}

impl<S: Write> Write for ZLibStream<S> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        write_sync_engine(&mut self.inner, &mut self.engine, buf)
    }

    fn flush(&mut self) -> IoResult<()> {
        flush_sync_engine(&mut self.inner, &mut self.engine, false)
    }
}

impl<S: AsyncRead> AsyncRead for ZLibStream<S> {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        read_async_engine(&mut self.inner, &mut self.engine, buf).await
    }
}

impl<S: AsyncWrite> AsyncWrite for ZLibStream<S> {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        write_async_engine(&mut self.inner, &mut self.engine, buf).await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        flush_async_engine(&mut self.inner, &mut self.engine, false).await
    }
}
