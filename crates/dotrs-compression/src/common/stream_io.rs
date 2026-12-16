use alloc::vec::Vec;
#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
use dotrs::System::IO::{AsyncRead, AsyncWrite};
use dotrs::System::IO::{IoError, IoErrorKind, IoResult, Read, Write};

use super::error::{CompressionError, CompressionErrorKind, CompressionResult};
use super::options::FlushMode;

const DEFAULT_IO_BUF_CAP: usize = 8192;
const MAX_INPUT_BUF_CAP: usize = 1024 * 1024;

/// 非ジェネリック Sans-I/O デコーダトレイト
pub trait SansIoDecoder: Send {
    /// `input` を復号して `output` へ追記し、`(消費バイト数, 完了フラグ)` を返します。
    fn decode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        eof: bool,
    ) -> CompressionResult<(usize, bool)>;
}

/// 非ジェネリック Sans-I/O エンコーダトレイト
pub trait SansIoEncoder: Send {
    /// `input` を圧縮して `output` へ追記し、`(消費バイト数, 完了フラグ)` を返します。
    fn encode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        flush: FlushMode,
    ) -> CompressionResult<(usize, bool)>;
}

/// 単相化を抑止するための同期・非同期共通デコード駆動コア
#[derive(Debug)]
pub struct DecodeDriver {
    in_buf: Vec<u8>,
    in_start: usize,
    in_end: usize,
    out_buf: Vec<u8>,
    out_start: usize,
    eof: bool,
    finished: bool,
}

impl DecodeDriver {
    /// 既定の 8 KiB 入力バッファを備えた `DecodeDriver` を生成します。
    pub fn new() -> Self {
        let mut in_buf = Vec::with_capacity(DEFAULT_IO_BUF_CAP);
        in_buf.resize(DEFAULT_IO_BUF_CAP, 0);
        Self {
            in_buf,
            in_start: 0,
            in_end: 0,
            out_buf: Vec::new(),
            out_start: 0,
            eof: false,
            finished: false,
        }
    }

    fn compact_input(&mut self) {
        if self.in_start == 0 {
            return;
        }
        if self.in_start >= self.in_end {
            self.in_start = 0;
            self.in_end = 0;
            return;
        }
        if self.in_end <= self.in_buf.len() {
            let remaining = self.in_end.saturating_sub(self.in_start);
            self.in_buf.copy_within(self.in_start..self.in_end, 0);
            self.in_start = 0;
            self.in_end = remaining;
        }
    }

    fn grow_input_buffer(&mut self) -> CompressionResult<()> {
        self.compact_input();
        if self.in_end < self.in_buf.len() {
            return Ok(());
        }
        let next_cap = self.in_buf.len().saturating_mul(2);
        if self.in_buf.len() >= MAX_INPUT_BUF_CAP || next_cap > MAX_INPUT_BUF_CAP {
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "デコーダ入力バッファの上限 (1 MiB) を超過しました",
            ));
        }
        self.in_buf.resize(next_cap, 0);
        Ok(())
    }

    /// 同期ストリーム `&mut dyn Read` からデコード済みバイト列を読み取ります。
    pub fn read_sync(
        &mut self,
        reader: &mut dyn Read,
        codec: &mut dyn SansIoDecoder,
        dst: &mut [u8],
    ) -> IoResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }

        let mut need_read = false;
        loop {
            let out_n = self.take_output(dst);
            if out_n > 0 {
                return Ok(out_n);
            }
            if self.finished {
                return Ok(0);
            }

            let has_pending_input = self.in_start < self.in_end;
            if (!need_read && has_pending_input) || self.eof {
                let prev_out_len = self.out_buf.len();
                let prev_in_avail = self.in_end.saturating_sub(self.in_start);
                let done = self.step_codec(codec).map_err(IoError::from)?;
                if done {
                    continue;
                }
                let produced = self.out_buf.len().saturating_sub(prev_out_len);
                let new_in_avail = self.in_end.saturating_sub(self.in_start);
                if produced == 0 && new_in_avail == prev_in_avail && !self.eof {
                    need_read = true;
                }
                continue;
            }

            let free = self.pending_input_free_slice();
            if free.is_empty() {
                self.grow_input_buffer().map_err(IoError::from)?;
            }
            let read_res = {
                let free_slice = self.pending_input_free_slice();
                if free_slice.is_empty() {
                    return Err(IoError::new(
                        IoErrorKind::InvalidData,
                        "デコーダ入力バッファの空き領域を確保できませんでした",
                    ));
                }
                reader.read(free_slice)
            };
            match read_res {
                Ok(n) => {
                    self.commit_input(n);
                    need_read = false;
                }
                Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }

    /// 次回の入力読み込みに利用できる空きスライスを返します。
    pub fn pending_input_free_slice(&mut self) -> &mut [u8] {
        if self.in_end >= self.in_buf.len() {
            self.compact_input();
        }
        match self.in_buf.get_mut(self.in_end..) {
            Some(slice) => slice,
            None => &mut [],
        }
    }

    /// 入力バッファ末尾へ書き込まれたバイト数（`0` の場合は EOF 到達）を確定します。
    pub fn commit_input(&mut self, read_bytes: usize) {
        if read_bytes == 0 {
            self.eof = true;
            return;
        }
        let avail = self.in_buf.len().saturating_sub(self.in_end);
        let actual = read_bytes.min(avail);
        self.in_end = self.in_end.saturating_add(actual);
    }

    /// 蓄積された入力でデコーダを 1 ステップ進行させ、ストリーム完了時は `true` を返します。
    pub fn step_codec(&mut self, codec: &mut dyn SansIoDecoder) -> CompressionResult<bool> {
        if self.finished {
            return Ok(true);
        }
        if self.out_start >= self.out_buf.len() {
            self.out_buf.clear();
            self.out_start = 0;
        }
        let input = match self.in_buf.get(self.in_start..self.in_end) {
            Some(slice) => slice,
            None => &[],
        };
        let prev_out_len = self.out_buf.len();
        let (consumed, done) = codec.decode_chunk(input, &mut self.out_buf, self.eof)?;
        if consumed > input.len() {
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "デコーダが入力長を超える消費バイト数を返しました",
            ));
        }
        self.in_start = self.in_start.saturating_add(consumed);
        if self.in_start >= self.in_end {
            self.in_start = 0;
            self.in_end = 0;
        }
        if done {
            self.finished = true;
            return Ok(true);
        }

        let produced = self.out_buf.len().saturating_sub(prev_out_len);
        if consumed == 0 && produced == 0 {
            if self.eof {
                return Err(CompressionError::new(
                    CompressionErrorKind::UnexpectedEof,
                    "終端到達時点で未完了の圧縮データが残っています",
                ));
            }
            if self.in_end.saturating_sub(self.in_start) >= self.in_buf.len() {
                self.grow_input_buffer()?;
            }
        }
        Ok(false)
    }

    /// 出力バッファから最大 `dst.len()` バイトを `dst` へ取り出し、コピーしたバイト数を返します。
    pub fn take_output(&mut self, dst: &mut [u8]) -> usize {
        if dst.is_empty() || self.out_start >= self.out_buf.len() {
            return 0;
        }
        let Some(avail) = self.out_buf.get(self.out_start..) else {
            return 0;
        };
        let copy_len = dst.len().min(avail.len());
        let (Some(dst_slice), Some(src_slice)) = (dst.get_mut(..copy_len), avail.get(..copy_len)) else {
            return 0;
        };
        dst_slice.copy_from_slice(src_slice);
        self.out_start = self.out_start.saturating_add(copy_len);
        if self.out_start >= self.out_buf.len() {
            self.out_buf.clear();
            self.out_start = 0;
        }
        copy_len
    }

    /// 出力バッファに未取得データが残っているかを返します。
    pub fn has_pending_output(&self) -> bool {
        self.out_start < self.out_buf.len()
    }

    /// デコードが終端まで完了したかを返します。
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// 下位ストリームが EOF に到達したかを返します。
    pub fn is_eof(&self) -> bool {
        self.eof
    }
}

impl Default for DecodeDriver {
    fn default() -> Self {
        Self::new()
    }
}

/// 単相化を抑止するための同期・非同期共通エンコード駆動コア
#[derive(Debug)]
pub struct EncodeDriver {
    out_buf: Vec<u8>,
    out_start: usize,
    finished: bool,
}

impl EncodeDriver {
    /// 空の待機出力バッファを備えた `EncodeDriver` を生成します。
    pub fn new() -> Self {
        Self {
            out_buf: Vec::new(),
            out_start: 0,
            finished: false,
        }
    }

    fn drain_output_sync(&mut self, writer: &mut dyn Write) -> IoResult<()> {
        while self.out_start < self.out_buf.len() {
            let Some(pending) = self.out_buf.get(self.out_start..) else {
                break;
            };
            match writer.write(pending) {
                Ok(0) => {
                    return Err(IoError::new(
                        IoErrorKind::WriteZero,
                        "圧縮出力の書き込みで 0 バイトしか書き込めませんでした",
                    ));
                }
                Ok(n) => {
                    self.advance_output(n);
                }
                Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    /// `src` をエンコーダへ供給し、生成された圧縮データを `&mut dyn Write` へ同期出力します。
    pub fn write_sync(
        &mut self,
        writer: &mut dyn Write,
        codec: &mut dyn SansIoEncoder,
        src: &[u8],
    ) -> IoResult<usize> {
        if self.finished {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "すでに終端処理済みのストリームへ書き込むことはできません",
            ));
        }
        if src.is_empty() {
            return Ok(0);
        }

        let mut total_consumed = 0usize;
        while total_consumed < src.len() {
            self.drain_output_sync(writer)?;
            let Some(remaining) = src.get(total_consumed..) else {
                break;
            };
            let prev_out_len = self.out_buf.len();
            let (consumed, done) = self
                .step_encode(codec, remaining, FlushMode::None)
                .map_err(IoError::from)?;
            let produced = self.out_buf.len().saturating_sub(prev_out_len);
            total_consumed = total_consumed.saturating_add(consumed);
            self.drain_output_sync(writer)?;
            if done {
                break;
            }
            if consumed == 0 && produced == 0 {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "エンコーダが入出力を行わず停止しました",
                ));
            }
        }
        Ok(total_consumed)
    }

    /// 圧縮バッファのフラッシュまたは終端確定を同期実行します。
    pub fn flush_sync(
        &mut self,
        writer: &mut dyn Write,
        codec: &mut dyn SansIoEncoder,
        finish: bool,
    ) -> IoResult<()> {
        if self.finished {
            self.drain_output_sync(writer)?;
            return writer.flush();
        }
        if !finish {
            self.drain_output_sync(writer)?;
            let _ = self
                .step_encode(codec, &[], FlushMode::Sync)
                .map_err(IoError::from)?;
            self.drain_output_sync(writer)?;
            return writer.flush();
        }

        loop {
            self.drain_output_sync(writer)?;
            let prev_out_len = self.out_buf.len();
            let (_, done) = self
                .step_encode(codec, &[], FlushMode::Finish)
                .map_err(IoError::from)?;
            let produced = self.out_buf.len().saturating_sub(prev_out_len);
            self.drain_output_sync(writer)?;
            if done {
                break;
            }
            if produced == 0 {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "エンコーダが終端フラッシュを完了できませんでした",
                ));
            }
        }
        writer.flush()
    }

    /// エンコーダを 1 ステップ駆動し、`(消費バイト数, 完了フラグ)` を返します。
    pub fn step_encode(
        &mut self,
        codec: &mut dyn SansIoEncoder,
        src: &[u8],
        flush: FlushMode,
    ) -> CompressionResult<(usize, bool)> {
        if self.out_start >= self.out_buf.len() {
            self.out_buf.clear();
            self.out_start = 0;
        }
        let (consumed, done) = codec.encode_chunk(src, &mut self.out_buf, flush)?;
        if consumed > src.len() {
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "エンコーダが入力長を超える消費バイト数を返しました",
            ));
        }
        if done {
            self.finished = true;
        }
        Ok((consumed, done))
    }

    /// 未書き込みの出力バイトスライスを返します。
    pub fn pending_output_slice(&self) -> &[u8] {
        match self.out_buf.get(self.out_start..) {
            Some(slice) => slice,
            None => &[],
        }
    }

    /// 出力先へ書き込み完了したバイト数分だけ内部カーソルを進めます。
    pub fn advance_output(&mut self, written: usize) {
        let avail = self.out_buf.len().saturating_sub(self.out_start);
        let actual = written.min(avail);
        self.out_start = self.out_start.saturating_add(actual);
        if self.out_start >= self.out_buf.len() {
            self.out_buf.clear();
            self.out_start = 0;
        }
    }

    /// 終端フラッシュが完了したかを返します。
    pub fn is_finished(&self) -> bool {
        self.finished
    }
}

impl Default for EncodeDriver {
    fn default() -> Self {
        Self::new()
    }
}

/// 同期・非同期ストリームの共通デコード／エンコード状態機械
#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
#[derive(Debug)]
pub(crate) enum StreamEngine<D, E> {
    Decode { codec: D, driver: DecodeDriver },
    Encode { codec: E, driver: EncodeDriver },
}

#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
pub(crate) async fn read_async_with_driver<R: AsyncRead + ?Sized>(
    reader: &mut R,
    driver: &mut DecodeDriver,
    codec: &mut dyn SansIoDecoder,
    buf: &mut [u8],
) -> IoResult<usize> {
    if buf.is_empty() {
        return Ok(0);
    }

    let mut need_read = false;
    loop {
        let out_n = driver.take_output(buf);
        if out_n > 0 {
            return Ok(out_n);
        }
        if driver.is_finished() {
            return Ok(0);
        }

        if !need_read {
            let done = driver.step_codec(codec).map_err(IoError::from)?;
            if done || driver.has_pending_output() || driver.is_eof() {
                continue;
            }
            need_read = true;
        }

        let read_res = {
            let free_slice = driver.pending_input_free_slice();
            if free_slice.is_empty() {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "非同期デコーダ入力バッファの空き領域を確保できませんでした",
                ));
            }
            reader.read_async(free_slice).await
        };
        match read_res {
            Ok(n) => {
                driver.commit_input(n);
                need_read = false;
            }
            Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
async fn drain_output_async<W: AsyncWrite + ?Sized>(
    writer: &mut W,
    driver: &mut EncodeDriver,
) -> IoResult<()> {
    loop {
        let pending = driver.pending_output_slice();
        if pending.is_empty() {
            return Ok(());
        }
        match writer.write_async(pending).await {
            Ok(0) => {
                return Err(IoError::new(
                    IoErrorKind::WriteZero,
                    "非同期圧縮出力の書き込みで 0 バイトしか書き込めませんでした",
                ));
            }
            Ok(n) => {
                driver.advance_output(n);
            }
            Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
pub(crate) async fn write_async_with_driver<W: AsyncWrite + ?Sized>(
    writer: &mut W,
    driver: &mut EncodeDriver,
    codec: &mut dyn SansIoEncoder,
    src: &[u8],
) -> IoResult<usize> {
    if driver.is_finished() {
        return Err(IoError::new(
            IoErrorKind::InvalidInput,
            "すでに終端処理済みのストリームへ書き込むことはできません",
        ));
    }
    if src.is_empty() {
        return Ok(0);
    }

    let mut total_consumed = 0usize;
    while total_consumed < src.len() {
        drain_output_async(writer, driver).await?;
        let Some(remaining) = src.get(total_consumed..) else {
            break;
        };
        let (consumed, done) = driver
            .step_encode(codec, remaining, FlushMode::None)
            .map_err(IoError::from)?;
        total_consumed = total_consumed.saturating_add(consumed);
        drain_output_async(writer, driver).await?;
        if done {
            break;
        }
        if consumed == 0 && driver.pending_output_slice().is_empty() {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "非同期エンコーダが入出力を行わず停止しました",
            ));
        }
    }
    Ok(total_consumed)
}

#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
pub(crate) async fn flush_async_with_driver<W: AsyncWrite + ?Sized>(
    writer: &mut W,
    driver: &mut EncodeDriver,
    codec: &mut dyn SansIoEncoder,
    finish: bool,
) -> IoResult<()> {
    if driver.is_finished() {
        drain_output_async(writer, driver).await?;
        return writer.flush_async().await;
    }

    if !finish {
        drain_output_async(writer, driver).await?;
        let _ = driver
            .step_encode(codec, &[], FlushMode::Sync)
            .map_err(IoError::from)?;
        drain_output_async(writer, driver).await?;
        return writer.flush_async().await;
    }

    loop {
        drain_output_async(writer, driver).await?;
        let (_, done) = driver
            .step_encode(codec, &[], FlushMode::Finish)
            .map_err(IoError::from)?;
        let has_pending = !driver.pending_output_slice().is_empty();
        drain_output_async(writer, driver).await?;
        if done {
            break;
        }
        if !has_pending {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "非同期エンコーダが終端フラッシュを完了できませんでした",
            ));
        }
    }
    writer.flush_async().await
}

#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
pub(crate) fn read_sync_engine<R: Read, D: SansIoDecoder, E: SansIoEncoder>(
    inner: &mut R,
    engine: &mut StreamEngine<D, E>,
    buf: &mut [u8],
) -> IoResult<usize> {
    match engine {
        StreamEngine::Decode { codec, driver } => driver.read_sync(inner, codec, buf),
        StreamEngine::Encode { .. } => Err(IoError::new(
            IoErrorKind::InvalidInput,
            "圧縮モードのストリームからは読み取れません",
        )),
    }
}

#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
pub(crate) fn write_sync_engine<W: Write, D: SansIoDecoder, E: SansIoEncoder>(
    inner: &mut W,
    engine: &mut StreamEngine<D, E>,
    buf: &[u8],
) -> IoResult<usize> {
    match engine {
        StreamEngine::Encode { codec, driver } => driver.write_sync(inner, codec, buf),
        StreamEngine::Decode { .. } => Err(IoError::new(
            IoErrorKind::InvalidInput,
            "展開モードのストリームへは書き込めません",
        )),
    }
}

#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
pub(crate) fn flush_sync_engine<W: Write, D: SansIoDecoder, E: SansIoEncoder>(
    inner: &mut W,
    engine: &mut StreamEngine<D, E>,
    finish: bool,
) -> IoResult<()> {
    match engine {
        StreamEngine::Encode { codec, driver } => driver.flush_sync(inner, codec, finish),
        StreamEngine::Decode { .. } => Err(IoError::new(
            IoErrorKind::InvalidInput,
            "展開モードのストリームはフラッシュできません",
        )),
    }
}

#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
pub(crate) fn finish_sync_engine<W: Write, D: SansIoDecoder, E: SansIoEncoder>(
    inner: &mut W,
    engine: &mut StreamEngine<D, E>,
    decode_err_msg: &'static str,
) -> CompressionResult<()> {
    match engine {
        StreamEngine::Encode { codec, driver } => {
            driver.flush_sync(inner, codec, true)?;
            Ok(())
        }
        StreamEngine::Decode { .. } => Err(CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            decode_err_msg,
        )),
    }
}

#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
pub(crate) async fn read_async_engine<R: AsyncRead, D: SansIoDecoder, E: SansIoEncoder>(
    inner: &mut R,
    engine: &mut StreamEngine<D, E>,
    buf: &mut [u8],
) -> IoResult<usize> {
    match engine {
        StreamEngine::Decode { codec, driver } => {
            read_async_with_driver(inner, driver, codec, buf).await
        }
        StreamEngine::Encode { .. } => Err(IoError::new(
            IoErrorKind::InvalidInput,
            "圧縮モードのストリームからは読み取れません",
        )),
    }
}

#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
pub(crate) async fn write_async_engine<W: AsyncWrite, D: SansIoDecoder, E: SansIoEncoder>(
    inner: &mut W,
    engine: &mut StreamEngine<D, E>,
    buf: &[u8],
) -> IoResult<usize> {
    match engine {
        StreamEngine::Encode { codec, driver } => {
            write_async_with_driver(inner, driver, codec, buf).await
        }
        StreamEngine::Decode { .. } => Err(IoError::new(
            IoErrorKind::InvalidInput,
            "展開モードのストリームへは書き込めません",
        )),
    }
}

#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
pub(crate) async fn flush_async_engine<W: AsyncWrite, D: SansIoDecoder, E: SansIoEncoder>(
    inner: &mut W,
    engine: &mut StreamEngine<D, E>,
    finish: bool,
) -> IoResult<()> {
    match engine {
        StreamEngine::Encode { codec, driver } => {
            flush_async_with_driver(inner, driver, codec, finish).await
        }
        StreamEngine::Decode { .. } => Err(IoError::new(
            IoErrorKind::InvalidInput,
            "展開モードのストリームはフラッシュできません",
        )),
    }
}

#[cfg(any(feature = "deflate", feature = "gzip", feature = "zstd"))]
pub(crate) async fn finish_async_engine<W: AsyncWrite, D: SansIoDecoder, E: SansIoEncoder>(
    inner: &mut W,
    engine: &mut StreamEngine<D, E>,
    decode_err_msg: &'static str,
) -> CompressionResult<()> {
    match engine {
        StreamEngine::Encode { codec, driver } => {
            flush_async_with_driver(inner, driver, codec, true).await?;
            Ok(())
        }
        StreamEngine::Decode { .. } => Err(CompressionError::new(
            CompressionErrorKind::InvalidParameter,
            decode_err_msg,
        )),
    }
}
