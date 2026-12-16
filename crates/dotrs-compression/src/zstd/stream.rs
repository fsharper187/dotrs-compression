use dotrs::System::IO::{AsyncRead, AsyncWrite, IoResult, Read, Write};

use crate::common::{
    CompressionLevel, CompressionMode, CompressionResult, DecodeDriver, EncodeDriver,
    StreamEngine, finish_async_engine, finish_sync_engine, flush_async_engine, flush_sync_engine,
    read_async_engine, read_sync_engine, write_async_engine, write_sync_engine,
};

use super::dec_frame::{ZstdDecoder, ZstdDecoderOptions};
use super::dict::ZstdDictionary;
use super::enc_block::ZstdEncoder;
use super::params::ZstdEncoderOptions;

/// RFC 8878 Zstandard コンテナの同期・非同期圧縮/展開ストリーム
#[derive(Debug)]
pub struct ZstandardStream<S> {
    inner: S,
    engine: StreamEngine<ZstdDecoder, ZstdEncoder>,
}

impl<S> ZstandardStream<S> {
    /// 指定した動作モード（展開または標準レベルの圧縮）で `ZstandardStream` を生成します。
    pub fn new(inner: S, mode: CompressionMode) -> Self {
        let engine = match mode {
            CompressionMode::Decompress => StreamEngine::Decode {
                codec: ZstdDecoder::new(),
                driver: DecodeDriver::new(),
            },
            CompressionMode::Compress => StreamEngine::Encode {
                codec: ZstdEncoder::new(CompressionLevel::Optimal),
                driver: EncodeDriver::new(),
            },
        };
        Self { inner, engine }
    }

    /// 指定した圧縮レベルで圧縮モードの `ZstandardStream` を生成します。
    pub fn with_level(inner: S, level: CompressionLevel) -> Self {
        Self {
            inner,
            engine: StreamEngine::Encode {
                codec: ZstdEncoder::new(level),
                driver: EncodeDriver::new(),
            },
        }
    }

    /// 指定した `ZstdEncoderOptions` で圧縮モードの `ZstandardStream` を生成します。
    pub fn with_encoder_options(inner: S, options: ZstdEncoderOptions) -> Self {
        Self {
            inner,
            engine: StreamEngine::Encode {
                codec: ZstdEncoder::with_options(options),
                driver: EncodeDriver::new(),
            },
        }
    }

    /// 指定した `ZstdDecoderOptions` で展開モードの `ZstandardStream` を生成します。
    pub fn with_decoder_options(inner: S, options: ZstdDecoderOptions) -> Self {
        Self {
            inner,
            engine: StreamEngine::Decode {
                codec: ZstdDecoder::with_options(options),
                driver: DecodeDriver::new(),
            },
        }
    }

    /// 指定した動作モード・圧縮レベル・辞書を用いて `ZstandardStream` を生成します。
    pub fn with_dictionary(
        inner: S,
        mode: CompressionMode,
        level: CompressionLevel,
        dict: ZstdDictionary,
    ) -> Self {
        let engine = match mode {
            CompressionMode::Decompress => StreamEngine::Decode {
                codec: ZstdDecoder::with_dictionary(ZstdDecoderOptions::new(), dict),
                driver: DecodeDriver::new(),
            },
            CompressionMode::Compress => StreamEngine::Encode {
                codec: ZstdEncoder::with_dictionary(
                    ZstdEncoderOptions::new().with_level(level),
                    dict,
                ),
                driver: EncodeDriver::new(),
            },
        };
        Self { inner, engine }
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

impl<S: Write> ZstandardStream<S> {
    /// 圧縮終端ブロックおよび必要に応じて xxHash64 チェックサムを書き出してフラッシュし、内部ストリームを返します。
    pub fn finish(mut self) -> CompressionResult<S> {
        finish_sync_engine(
            &mut self.inner,
            &mut self.engine,
            "展開モードの ZstandardStream に対して finish を呼び出すことはできません",
        )?;
        Ok(self.inner)
    }
}

impl<S: AsyncWrite> ZstandardStream<S> {
    /// 圧縮終端ブロックおよび必要に応じて xxHash64 チェックサムを非同期で書き出してフラッシュし、内部ストリームを返します。
    pub async fn finish_async(mut self) -> CompressionResult<S> {
        finish_async_engine(
            &mut self.inner,
            &mut self.engine,
            "展開モードの ZstandardStream に対して finish_async を呼び出すことはできません",
        )
        .await?;
        Ok(self.inner)
    }
}

impl<S: Read> Read for ZstandardStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        read_sync_engine(&mut self.inner, &mut self.engine, buf)
    }
}

impl<S: Write> Write for ZstandardStream<S> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        write_sync_engine(&mut self.inner, &mut self.engine, buf)
    }

    fn flush(&mut self) -> IoResult<()> {
        flush_sync_engine(&mut self.inner, &mut self.engine, false)
    }
}

impl<S: AsyncRead> AsyncRead for ZstandardStream<S> {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        read_async_engine(&mut self.inner, &mut self.engine, buf).await
    }
}

impl<S: AsyncWrite> AsyncWrite for ZstandardStream<S> {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        write_async_engine(&mut self.inner, &mut self.engine, buf).await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        flush_async_engine(&mut self.inner, &mut self.engine, false).await
    }
}
