use alloc::vec::Vec;

use super::error::{CompressionError, CompressionErrorKind, CompressionResult};

const MAX_BACKWARD_OVERFLOW_BITS: u32 = 64;

/// 前方 LSB-first ビット読み取り器（Deflate / FSE ヘッダ用）
#[derive(Clone, Debug)]
pub struct BitReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    acc: u64,
    bits: u8,
}

impl<'a> BitReader<'a> {
    /// 指定したバイトスライスから前方 `BitReader` を生成します。
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            acc: 0,
            bits: 0,
        }
    }

    /// アキュムレータに少なくとも `n` ビット（`n <= 56`）が利用可能になるまで補充します。
    pub fn ensure(&mut self, n: u8) -> bool {
        if n > 56 {
            return false;
        }
        while self.bits < n {
            let Some(&byte) = self.bytes.get(self.pos) else {
                return false;
            };
            self.acc |= u64::from(byte) << self.bits;
            self.bits = self.bits.saturating_add(8);
            self.pos = self.pos.saturating_add(1);
        }
        true
    }

    /// 先頭 `n` ビット（`n <= 32`）を消費せずに参照します。
    pub fn peek_bits(&mut self, n: u8) -> CompressionResult<u32> {
        if n > 32 {
            return Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "先読みビット数は 32 以下である必要があります",
            ));
        }
        if n == 0 {
            return Ok(0);
        }
        if !self.ensure(n) {
            return Err(CompressionError::new(
                CompressionErrorKind::UnexpectedEof,
                "ビットストリームの途中で予期しない入力終端に達しました",
            ));
        }
        let mask = if n == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << n) - 1
        };
        Ok((self.acc & mask) as u32)
    }

    /// 先頭 `n` ビット（`n <= 56`）を破棄します。
    pub fn drop_bits(&mut self, n: u8) -> CompressionResult<()> {
        if n > 56 {
            return Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "破棄ビット数は 56 以下である必要があります",
            ));
        }
        if n == 0 {
            return Ok(());
        }
        if !self.ensure(n) {
            return Err(CompressionError::new(
                CompressionErrorKind::UnexpectedEof,
                "ビットストリームの途中で予期しない入力終端に達しました",
            ));
        }
        self.acc >>= n;
        self.bits = self.bits.saturating_sub(n);
        Ok(())
    }

    /// 先頭 `n` ビット（`n <= 32`）を読み取り、消費します。
    pub fn read_bits(&mut self, n: u8) -> CompressionResult<u32> {
        let value = self.peek_bits(n)?;
        self.acc >>= n;
        self.bits = self.bits.saturating_sub(n);
        Ok(value)
    }

    /// 次のバイト境界まで端数ビットを破棄し、未消費バイトを位置へ戻します。
    pub fn align_to_byte(&mut self) {
        let discard = self.bits & 7;
        if discard > 0 {
            self.acc >>= discard;
            self.bits = self.bits.saturating_sub(discard);
        }
        let unconsumed_bytes = (self.bits / 8) as usize;
        self.pos = self.pos.saturating_sub(unconsumed_bytes);
        self.acc = 0;
        self.bits = 0;
    }

    /// バイト境界に揃えた上でリトルエンディアン 16 ビット整数を読み取ります。
    pub fn read_aligned_u16_le(&mut self) -> CompressionResult<u16> {
        self.align_to_byte();
        let Some(&b0) = self.bytes.get(self.pos) else {
            return Err(CompressionError::new(
                CompressionErrorKind::UnexpectedEof,
                "16 ビット整数の読み取り中に予期しない入力終端に達しました",
            ));
        };
        let Some(&b1) = self.bytes.get(self.pos.saturating_add(1)) else {
            return Err(CompressionError::new(
                CompressionErrorKind::UnexpectedEof,
                "16 ビット整数の読み取り中に予期しない入力終端に達しました",
            ));
        };
        self.pos = self.pos.saturating_add(2);
        Ok(u16::from_le_bytes([b0, b1]))
    }

    /// バイト境界に揃えた残りのスライスを返します。
    pub fn remaining_aligned_slice(&mut self) -> &'a [u8] {
        self.align_to_byte();
        match self.bytes.get(self.pos..) {
            Some(rest) => rest,
            None => &[],
        }
    }

    /// 現在までに消費された（または部分消費された）バイト数を返します。
    pub fn bytes_consumed(&self) -> usize {
        self.pos.saturating_sub((self.bits / 8) as usize)
    }

    /// 読み取り可能な残りビット数を返します。
    pub fn available_bits(&self) -> usize {
        let remaining_bytes = self.bytes.len().saturating_sub(self.pos);
        remaining_bytes
            .saturating_mul(8)
            .saturating_add(usize::from(self.bits))
    }
}

/// 前方 LSB-first ビット書き込み器
#[derive(Clone, Debug)]
pub struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    bits: u8,
}

impl BitWriter {
    /// 指定した初期バイト容量で `BitWriter` を生成します。
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            acc: 0,
            bits: 0,
        }
    }

    /// 下位 `n` ビット（`n <= 32`）を書き込みます。
    pub fn write_bits(&mut self, value: u32, n: u8) {
        self.write_bits_u64(u64::from(value), n.min(32));
    }

    /// 下位 `n` ビット（`n <= 64`）を書き込みます。
    pub fn write_bits_u64(&mut self, value: u64, n: u8) {
        let n = n.min(64);
        if n == 0 {
            return;
        }
        if n > 56 {
            self.write_bits_u64(value, 32);
            self.write_bits_u64(value >> 32, n.saturating_sub(32));
            return;
        }
        let mask = (1u64 << n) - 1;
        self.acc |= (value & mask) << self.bits;
        self.bits = self.bits.saturating_add(n);
        while self.bits >= 8 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc >>= 8;
            self.bits = self.bits.saturating_sub(8);
        }
    }

    /// 端数ビットを 0 埋めしてバイト境界まで書き出します。
    pub fn align_to_byte(&mut self) {
        while self.bits >= 8 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc >>= 8;
            self.bits = self.bits.saturating_sub(8);
        }
        if self.bits > 0 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc = 0;
            self.bits = 0;
        }
    }

    /// バイト境界へ揃えた後にバイトスライスをそのまま書き込みます。
    pub fn write_aligned_bytes(&mut self, data: &[u8]) {
        self.align_to_byte();
        self.out.extend_from_slice(data);
    }

    /// 端数ビットをフラッシュして生成済みバイト列を返します。
    pub fn finish(mut self) -> Vec<u8> {
        self.align_to_byte();
        self.out
    }

    /// バイト境界まで確定済みのバイト列を取り出し、未確定端数ビットは保持します。
    pub fn take_bytes(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.out)
    }

    /// これまで書き込まれた合計ビット長を返します。
    pub fn bit_len(&self) -> usize {
        self.out
            .len()
            .saturating_mul(8)
            .saturating_add(usize::from(self.bits))
    }
}

/// 逆方向 MSB-first センチネル付きビット読み取り器（RFC 8878 §4.1.1）
#[derive(Clone, Debug)]
pub struct BackwardBitReader<'a> {
    bytes: &'a [u8],
    cursor: usize,
    acc: u64,
    bits: u8,
    overflow_bits: u32,
}

impl<'a> BackwardBitReader<'a> {
    /// 末尾センチネル `1` ビットを検証して逆方向 `BackwardBitReader` を構築します。
    pub fn create(bytes: &'a [u8]) -> CompressionResult<Self> {
        let Some(&last) = bytes.last() else {
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "逆方向ビットストリームが空です",
            ));
        };
        if last == 0 {
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "逆方向ビットストリームの終端バイトが 0x00 です",
            ));
        }

        let top = 7u8.saturating_sub(last.leading_zeros() as u8);
        let data_mask = (1u8 << top).wrapping_sub(1);
        let initial_bits = last & data_mask;
        let acc = if top == 0 {
            0u64
        } else {
            u64::from(initial_bits) << 64u8.saturating_sub(top)
        };
        let cursor = bytes.len().saturating_sub(1);

        let mut reader = Self {
            bytes,
            cursor,
            acc,
            bits: top,
            overflow_bits: 0,
        };
        reader.reload();
        Ok(reader)
    }

    /// 未読バイトを先頭方向へ遡りながらアキュムレータ上位側へ補充します。
    pub fn reload(&mut self) {
        while self.bits <= 56 && self.cursor > 0 {
            let next_idx = self.cursor.saturating_sub(1);
            let Some(&byte) = self.bytes.get(next_idx) else {
                break;
            };
            self.cursor = next_idx;
            let shift = 56u8.saturating_sub(self.bits);
            self.acc |= u64::from(byte) << shift;
            self.bits = self.bits.saturating_add(8);
        }
    }

    /// アキュムレータ補充を行いつつ `n` ビット（`0..=25`）を MSB 側から読み取ります。
    pub fn read_bits(&mut self, n: u8) -> CompressionResult<u32> {
        if n > 25 {
            return Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "逆方向ビットストリームの 1 回の読み取り幅は 25 ビット以下である必要があります",
            ));
        }
        if n == 0 {
            return Ok(0);
        }
        if self.bits < n && self.cursor > 0 {
            self.reload();
        }
        if self.bits >= n {
            let shift = 64u8.saturating_sub(n);
            let value = (self.acc >> shift) as u32;
            self.acc <<= n;
            self.bits = self.bits.saturating_sub(n);
            return Ok(value);
        }

        let deficit = u32::from(n.saturating_sub(self.bits));
        let next_overflow = self.overflow_bits.saturating_add(deficit);
        if next_overflow > MAX_BACKWARD_OVERFLOW_BITS {
            return Err(CompressionError::new(
                CompressionErrorKind::UnexpectedEof,
                "逆方向ビットストリームの有効ビット終端を超過しました",
            ));
        }
        let shift = 64u8.saturating_sub(n);
        let value = (self.acc >> shift) as u32;
        self.acc = 0;
        self.bits = 0;
        self.overflow_bits = next_overflow;
        Ok(value)
    }

    /// アキュムレータ残量で足りる場合に補充なしで `n` ビット（`0..=25`）を読み取ります。
    pub fn read_bits_fast(&mut self, n: u8) -> CompressionResult<u32> {
        if n > 25 {
            return Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "逆方向ビットストリームの 1 回の読み取り幅は 25 ビット以下である必要があります",
            ));
        }
        if n == 0 {
            return Ok(0);
        }
        if self.bits >= n {
            let shift = 64u8.saturating_sub(n);
            let value = (self.acc >> shift) as u32;
            self.acc <<= n;
            self.bits = self.bits.saturating_sub(n);
            return Ok(value);
        }
        self.read_bits(n)
    }

    /// 余剰ビットも 0 オーバーフローもなく厳密にストリーム終端へ到達したかを返します。
    pub fn is_exhausted_clean(&self) -> bool {
        self.cursor == 0 && self.bits == 0 && self.overflow_bits == 0
    }
}

/// 逆方向ストリーム用ビット書き込み器（RFC 8878 §4.1.1 終端 `1` センチネル付与）
#[derive(Clone, Debug)]
pub struct BackwardBitWriter {
    out: Vec<u8>,
    acc: u64,
    bits: u8,
}

impl BackwardBitWriter {
    /// 指定した初期バイト容量で `BackwardBitWriter` を生成します。
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            acc: 0,
            bits: 0,
        }
    }

    /// 下位 `n` ビット（`0..=25`）を逆方向ストリームへ書き込みます。
    pub fn write_bits(&mut self, value: u32, n: u8) {
        let n = n.min(25);
        if n == 0 {
            return;
        }
        let mask = (1u64 << n) - 1;
        self.acc |= (u64::from(value) & mask) << self.bits;
        self.bits = self.bits.saturating_add(n);
        while self.bits >= 8 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc >>= 8;
            self.bits = self.bits.saturating_sub(8);
        }
    }

    /// 最上位へ終端 `1` ビットセンチネルを付与してバイト列を確定します。
    pub fn finish(mut self) -> Vec<u8> {
        self.acc |= 1u64 << self.bits;
        self.bits = self.bits.saturating_add(1);
        while self.bits >= 8 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc >>= 8;
            self.bits = self.bits.saturating_sub(8);
        }
        if self.bits > 0 {
            self.out.push((self.acc & 0xFF) as u8);
        }
        self.out
    }
}
