use alloc::vec::Vec;

use super::error::{CompressionError, CompressionErrorKind, CompressionResult};

const MAX_WINDOW_LOG: u8 = 30;
const MIN_GROW_CAP: usize = 64;

/// 遅延拡張と辞書プレフィックス仮想履歴を備えた 2 冪リングウィンドウ
#[derive(Clone, Debug)]
pub struct RingWindow {
    buf: Vec<u8>,
    mask: usize,
    cap: usize,
    pos: usize,
    total_written: u64,
    prefix: Vec<u8>,
}

impl RingWindow {
    /// 指定した `window_log`（`<= 30`）と初期容量 `initial_cap` から `RingWindow` を構築します。
    pub fn create(window_log: u8, initial_cap: usize) -> CompressionResult<Self> {
        if window_log > MAX_WINDOW_LOG {
            return Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "window_log は 30 以下である必要があります",
            ));
        }
        let Some(cap) = 1usize.checked_shl(u32::from(window_log)) else {
            return Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "ウィンドウサイズがアドレス空間の上限を超えています",
            ));
        };
        let mask = cap.saturating_sub(1);
        let init_len = initial_cap.min(cap);
        let mut buf = Vec::with_capacity(init_len);
        buf.resize(init_len, 0);

        Ok(Self {
            buf,
            mask,
            cap,
            pos: 0,
            total_written: 0,
            prefix: Vec::new(),
        })
    }

    /// 仮想履歴として参照される辞書プレフィックスを設定します。
    pub fn set_prefix(&mut self, prefix: &[u8]) {
        self.prefix.clear();
        self.prefix.extend_from_slice(prefix);
    }

    /// ウィンドウの書き込み状態とプレフィックスを初期状態へ戻します。
    pub fn reset(&mut self) {
        self.buf.fill(0);
        self.pos = 0;
        self.total_written = 0;
        self.prefix.clear();
    }

    /// これまでウィンドウへ書き込まれた累計バイト数を返します。
    pub fn total_written(&self) -> u64 {
        self.total_written
    }

    /// 現時点で一致参照できる最大距離を返します。
    pub fn max_distance(&self) -> usize {
        if self.total_written >= self.cap as u64 {
            self.cap
        } else {
            let written = self.total_written as usize;
            written.saturating_add(self.prefix.len()).min(self.cap)
        }
    }

    fn ensure_linear_capacity(&mut self, required_len: usize) {
        if self.buf.len() >= self.cap || required_len <= self.buf.len() {
            return;
        }
        let target = required_len.min(self.cap);
        let mut new_len = self.buf.len().max(MIN_GROW_CAP.min(self.cap));
        while new_len < target {
            let doubled = new_len.saturating_mul(2);
            if doubled >= self.cap {
                new_len = self.cap;
                break;
            }
            new_len = doubled;
        }
        self.buf.resize(new_len.min(self.cap), 0);
    }

    /// リテラル 1 バイトをウィンドウ末尾へ追加します。
    pub fn push_literal(&mut self, byte: u8) {
        if self.buf.len() < self.cap {
            let next_pos = self.pos.saturating_add(1);
            self.ensure_linear_capacity(next_pos);
            if let Some(slot) = self.buf.get_mut(self.pos) {
                *slot = byte;
            }
            self.pos = next_pos;
            if self.buf.len() == self.cap {
                self.pos &= self.mask;
            }
        } else {
            if let Some(slot) = self.buf.get_mut(self.pos) {
                *slot = byte;
            }
            self.pos = self.pos.saturating_add(1) & self.mask;
        }
        self.total_written = self.total_written.saturating_add(1);
    }

    /// バイトスライスをウィンドウ末尾へ追加します。
    pub fn push_slice(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if data.len() >= self.cap {
            if self.buf.len() < self.cap {
                self.buf.resize(self.cap, 0);
            }
            let tail_start = data.len().saturating_sub(self.cap);
            if let (Some(dst), Some(src)) = (self.buf.get_mut(..self.cap), data.get(tail_start..)) {
                dst.copy_from_slice(src);
            }
            self.pos = 0;
            self.total_written = self.total_written.saturating_add(data.len() as u64);
            return;
        }

        if self.buf.len() < self.cap {
            let end = self.pos.saturating_add(data.len());
            if end <= self.cap {
                self.ensure_linear_capacity(end);
                if let Some(dst) = self.buf.get_mut(self.pos..end) {
                    dst.copy_from_slice(data);
                }
                self.pos = if self.buf.len() == self.cap {
                    end & self.mask
                } else {
                    end
                };
                self.total_written = self.total_written.saturating_add(data.len() as u64);
                return;
            }
            self.buf.resize(self.cap, 0);
        }

        let first_len = self.cap.saturating_sub(self.pos).min(data.len());
        let first_end = self.pos.saturating_add(first_len);
        if let (Some(dst), Some(src)) = (self.buf.get_mut(self.pos..first_end), data.get(..first_len)) {
            dst.copy_from_slice(src);
        }
        let second_len = data.len().saturating_sub(first_len);
        if second_len > 0 {
            if let (Some(dst), Some(src)) = (self.buf.get_mut(..second_len), data.get(first_len..)) {
                dst.copy_from_slice(src);
            }
        }
        self.pos = self.pos.saturating_add(data.len()) & self.mask;
        self.total_written = self.total_written.saturating_add(data.len() as u64);
    }

    /// 過去データまたは辞書プレフィックスから一致列をコピーし、`out` と本ウィンドウ双方へ追記します。
    pub fn copy_match(
        &mut self,
        distance: usize,
        length: usize,
        out: &mut Vec<u8>,
    ) -> CompressionResult<()> {
        if distance == 0 || distance > self.max_distance() {
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "一致距離が有効なウィンドウ範囲外です",
            ));
        }
        if length == 0 {
            return Ok(());
        }

        let mut remaining = length;
        out.reserve(remaining);

        if self.total_written < distance as u64 {
            let written_usize = self.total_written as usize;
            let need_from_prefix = distance.saturating_sub(written_usize);
            let Some(prefix_start) = self.prefix.len().checked_sub(need_from_prefix) else {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "一致参照が辞書プレフィックス範囲外に到達しました",
                ));
            };
            let from_prefix = remaining.min(need_from_prefix);
            let prefix_end = prefix_start.saturating_add(from_prefix);
            let Some(prefix_slice) = self.prefix.get(prefix_start..prefix_end) else {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "辞書プレフィックスの範囲取得に失敗しました",
                ));
            };
            let out_start = out.len();
            out.extend_from_slice(prefix_slice);
            if let Some(written_prefix) = out.get(out_start..) {
                self.push_slice(written_prefix);
            }
            remaining = remaining.saturating_sub(from_prefix);
            if remaining == 0 {
                return Ok(());
            }
        }

        if distance == 1 {
            let prev_idx = if self.pos > 0 {
                self.pos.saturating_sub(1)
            } else {
                self.cap.saturating_sub(1)
            };
            let Some(&byte) = self.buf.get(prev_idx) else {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "直前バイト参照がウィンドウ範囲外です",
                ));
            };
            let old_len = out.len();
            let Some(new_len) = old_len.checked_add(remaining) else {
                return Err(CompressionError::new(
                    CompressionErrorKind::InvalidParameter,
                    "出力バッファサイズが上限を超過しました",
                ));
            };
            out.resize(new_len, byte);
            if let Some(written_slice) = out.get(old_len..new_len) {
                self.push_slice(written_slice);
            }
            return Ok(());
        }

        while remaining > 0 {
            let chunk = remaining.min(distance);
            let start = if self.buf.len() < self.cap {
                let Some(s) = self.pos.checked_sub(distance) else {
                    return Err(CompressionError::new(
                        CompressionErrorKind::CorruptData,
                        "一致参照位置の算出に失敗しました",
                    ));
                };
                s
            } else {
                self.pos.wrapping_sub(distance) & self.mask
            };
            let contig_cap = if self.buf.len() < self.cap {
                self.buf.len().saturating_sub(start)
            } else {
                self.cap.saturating_sub(start)
            };
            let copy_len = chunk.min(contig_cap);
            if copy_len == 0 {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "ウィンドウから一致データを取得できませんでした",
                ));
            }
            let end = start.saturating_add(copy_len);
            let Some(src) = self.buf.get(start..end) else {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "ウィンドウの一致範囲取得に失敗しました",
                ));
            };
            let old_len = out.len();
            out.extend_from_slice(src);
            let pushed_end = old_len.saturating_add(copy_len);
            if let Some(pushed) = out.get(old_len..pushed_end) {
                self.push_slice(pushed);
            }
            remaining = remaining.saturating_sub(copy_len);
        }

        Ok(())
    }
}
