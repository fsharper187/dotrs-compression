use alloc::vec;
use alloc::vec::Vec;

const WINDOW_SIZE: usize = 32_768;
const WINDOW_MASK: usize = WINDOW_SIZE - 1;
const HASH_SIZE: usize = 32_768;
const HASH_MASK: usize = HASH_SIZE - 1;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;

/// LZ77 マッチ探索の生成トークン
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lz77Token {
    /// 未圧縮の単一バイト
    Literal(u8),
    /// 過去ウィンドウとの一致（長さ `3..=258`, 距離 `1..=32768`）
    Match { length: u16, distance: u16 },
}

#[derive(Clone, Copy, Debug)]
struct Lz77Params {
    max_chain: usize,
    good_len: usize,
    nice_len: usize,
    max_lazy: usize,
}

impl Lz77Params {
    const fn for_level(level: u8) -> Self {
        match level {
            0 => Self {
                max_chain: 0,
                good_len: 0,
                nice_len: 0,
                max_lazy: 0,
            },
            1 => Self {
                max_chain: 4,
                good_len: 4,
                nice_len: 16,
                max_lazy: 0,
            },
            2 => Self {
                max_chain: 8,
                good_len: 4,
                nice_len: 32,
                max_lazy: 0,
            },
            3 => Self {
                max_chain: 16,
                good_len: 8,
                nice_len: 64,
                max_lazy: 0,
            },
            4 => Self {
                max_chain: 16,
                good_len: 8,
                nice_len: 64,
                max_lazy: 8,
            },
            5 => Self {
                max_chain: 32,
                good_len: 8,
                nice_len: 128,
                max_lazy: 16,
            },
            6 => Self {
                max_chain: 64,
                good_len: 16,
                nice_len: 128,
                max_lazy: 32,
            },
            7 => Self {
                max_chain: 128,
                good_len: 32,
                nice_len: 258,
                max_lazy: 64,
            },
            8 => Self {
                max_chain: 256,
                good_len: 64,
                nice_len: 258,
                max_lazy: 128,
            },
            _ => Self {
                max_chain: 512,
                good_len: 258,
                nice_len: 258,
                max_lazy: 258,
            },
        }
    }
}

/// 32 KiB ウィンドウ ハッシュチェイン＋Lazy マッチファインダ
#[derive(Clone, Debug)]
pub(crate) struct Lz77Finder {
    params: Lz77Params,
    window: Vec<u8>,
    head: Vec<u32>,
    prev: Vec<u32>,
    hashed_until: usize,
}

impl Lz77Finder {
    pub(crate) fn new(level: u8) -> Self {
        Self {
            params: Lz77Params::for_level(level.min(9)),
            window: Vec::new(),
            head: Vec::new(),
            prev: Vec::new(),
            hashed_until: 0,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.window.clear();
        self.head.fill(0);
        self.prev.fill(0);
        self.hashed_until = 0;
    }

    fn ensure_tables(&mut self) {
        if self.head.is_empty() {
            self.head = vec![0u32; HASH_SIZE];
        }
        if self.prev.is_empty() {
            self.prev = vec![0u32; WINDOW_SIZE];
        }
    }

    fn slide_window(&mut self, shift: usize) {
        if shift == 0 || shift > self.window.len() {
            return;
        }
        let remain = self.window.len().saturating_sub(shift);
        self.window.copy_within(shift.., 0);
        self.window.truncate(remain);
        self.hashed_until = self.hashed_until.saturating_sub(shift);

        let shift_u32 = u32::try_from(shift).unwrap_or(u32::MAX);
        for slot in &mut self.head {
            *slot = slot.saturating_sub(shift_u32);
        }
        for slot in &mut self.prev {
            *slot = slot.saturating_sub(shift_u32);
        }
    }

    fn hash_at(&self, pos: usize) -> Option<usize> {
        let b0 = u32::from(*self.window.get(pos)?);
        let b1 = u32::from(*self.window.get(pos.saturating_add(1))?);
        let b2 = u32::from(*self.window.get(pos.saturating_add(2))?);
        let raw = (b0 << 16) | (b1 << 8) | b2;
        let h = (raw.wrapping_mul(0x1E35_A7BD) >> 17) as usize;
        Some(h & HASH_MASK)
    }

    fn insert_hash_at(&mut self, pos: usize, end_pos: usize) -> u32 {
        if pos < self.hashed_until || pos.saturating_add(MIN_MATCH) > end_pos {
            return 0;
        }
        self.hashed_until = pos.saturating_add(1);
        let Some(h) = self.hash_at(pos) else {
            return 0;
        };
        let Some(head_slot) = self.head.get_mut(h) else {
            return 0;
        };
        let prev_head = *head_slot;
        let cur_id = u32::try_from(pos.saturating_add(1)).unwrap_or(0);
        *head_slot = cur_id;
        if let Some(prev_slot) = self.prev.get_mut(pos & WINDOW_MASK) {
            *prev_slot = prev_head;
        }
        prev_head
    }

    fn find_best_match(
        &self,
        pos: usize,
        end_pos: usize,
        first_cand_id: u32,
        cur_best_len: usize,
    ) -> Option<(u16, u16)> {
        if first_cand_id == 0 || self.params.max_chain == 0 {
            return None;
        }
        let avail = end_pos.saturating_sub(pos).min(MAX_MATCH);
        if avail < MIN_MATCH {
            return None;
        }

        let mut chain_left = self.params.max_chain;
        if cur_best_len >= self.params.good_len {
            chain_left = (chain_left / 4).max(1);
        }

        let nice_len = self.params.nice_len.min(avail);
        let mut best_len = cur_best_len.max(MIN_MATCH.saturating_sub(1));
        let mut best_dist = 0usize;
        let mut cand_id = first_cand_id;

        while cand_id != 0 && chain_left > 0 {
            chain_left = chain_left.saturating_sub(1);
            let cand_pos = usize::try_from(cand_id.saturating_sub(1)).unwrap_or(usize::MAX);
            if cand_pos >= pos {
                break;
            }
            let dist = pos.saturating_sub(cand_pos);
            if dist == 0 || dist > WINDOW_SIZE {
                break;
            }

            // 最長記録末尾の 1 バイトが異なる候補を早期除外
            let check_off = best_len;
            let skip = check_off < avail
                && self.window.get(cand_pos.saturating_add(check_off))
                    != self.window.get(pos.saturating_add(check_off));

            if !skip {
                let mlen = self.measure_match(pos, cand_pos, avail);
                if mlen > best_len && mlen >= MIN_MATCH {
                    best_len = mlen;
                    best_dist = dist;
                    if best_len >= nice_len {
                        break;
                    }
                }
            }

            cand_id = self.prev.get(cand_pos & WINDOW_MASK).copied().unwrap_or(0);
        }

        if best_dist > 0 && best_len >= MIN_MATCH {
            let len_u16 = u16::try_from(best_len).ok()?;
            let dist_u16 = u16::try_from(best_dist).ok()?;
            Some((len_u16, dist_u16))
        } else {
            None
        }
    }

    fn measure_match(&self, pos: usize, cand_pos: usize, max_len: usize) -> usize {
        let (Some(cur_slice), Some(cand_slice)) = (
            self.window.get(pos..pos.saturating_add(max_len)),
            self.window.get(cand_pos..cand_pos.saturating_add(max_len)),
        ) else {
            return 0;
        };

        let mut matched = 0usize;
        for (c_chunk, p_chunk) in cur_slice.chunks_exact(8).zip(cand_slice.chunks_exact(8)) {
            if c_chunk == p_chunk {
                matched = matched.saturating_add(8);
            } else {
                for (&a, &b) in c_chunk.iter().zip(p_chunk.iter()) {
                    if a != b {
                        return matched;
                    }
                    matched = matched.saturating_add(1);
                }
                return matched;
            }
        }

        let rem_cur = cur_slice.get(matched..).unwrap_or(&[]);
        let rem_cand = cand_slice.get(matched..).unwrap_or(&[]);
        for (&a, &b) in rem_cur.iter().zip(rem_cand.iter()) {
            if a != b {
                break;
            }
            matched = matched.saturating_add(1);
        }
        matched
    }

    /// 入力ブロックを 32 KiB ウィンドウ履歴へ連結し、LZ77 トークン列へ変換します。
    pub(crate) fn compress_block(&mut self, block: &[u8], tokens: &mut Vec<Lz77Token>) {
        tokens.clear();
        if block.is_empty() {
            return;
        }
        self.ensure_tables();

        if self.window.len() > WINDOW_SIZE {
            let shift = self.window.len().saturating_sub(WINDOW_SIZE);
            self.slide_window(shift);
        }

        let start_pos = self.window.len();
        self.window.extend_from_slice(block);
        let end_pos = self.window.len();

        let mut pos = start_pos;
        let mut deferred_match: Option<(u16, u16)> = None;

        while pos < end_pos {
            let cur_match = if let Some(m) = deferred_match.take() {
                Some(m)
            } else {
                let head_id = self.insert_hash_at(pos, end_pos);
                self.find_best_match(pos, end_pos, head_id, 0)
            };

            let Some((cur_len, cur_dist)) = cur_match else {
                if let Some(&byte) = self.window.get(pos) {
                    tokens.push(Lz77Token::Literal(byte));
                }
                pos = pos.saturating_add(1);
                continue;
            };

            let cur_len_usize = usize::from(cur_len);
            if self.params.max_lazy > 0
                && cur_len_usize <= self.params.max_lazy
                && pos.saturating_add(MIN_MATCH + 1) <= end_pos
            {
                let next_pos = pos.saturating_add(1);
                let next_head = self.insert_hash_at(next_pos, end_pos);
                let next_match =
                    self.find_best_match(next_pos, end_pos, next_head, cur_len_usize);
                if let Some((next_len, next_dist)) = next_match {
                    if next_len > cur_len {
                        if let Some(&byte) = self.window.get(pos) {
                            tokens.push(Lz77Token::Literal(byte));
                        }
                        deferred_match = Some((next_len, next_dist));
                        pos = next_pos;
                        continue;
                    }
                }
            }

            tokens.push(Lz77Token::Match {
                length: cur_len,
                distance: cur_dist,
            });
            let skip_end = pos.saturating_add(cur_len_usize).min(end_pos);
            let mut k = pos.saturating_add(1);
            while k < skip_end {
                let _ = self.insert_hash_at(k, end_pos);
                k = k.saturating_add(1);
            }
            pos = skip_end;
        }
    }
}
