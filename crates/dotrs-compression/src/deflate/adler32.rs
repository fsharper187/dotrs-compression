const MOD_ADLER: u32 = 65_521;
const NMAX: usize = 5552;

/// RFC 1950 準拠の Adler-32 チェックサム計算器
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adler32 {
    s1: u32,
    s2: u32,
}

impl Default for Adler32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Adler32 {
    /// 初期値（`s1 = 1, s2 = 0`）で `Adler32` を生成します。
    pub const fn new() -> Self {
        Self { s1: 1, s2: 0 }
    }

    /// 既存の Adler-32 値（`0xSSSS_SSSS` 形式）を引き継いで `Adler32` を生成します。
    pub const fn with_initial(initial: u32) -> Self {
        Self {
            s1: (initial & 0xFFFF) % MOD_ADLER,
            s2: ((initial >> 16) & 0xFFFF) % MOD_ADLER,
        }
    }

    /// 入力バイト列で Adler-32 チェックサムを更新します。
    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut s1 = self.s1;
        let mut s2 = self.s2;
        for chunk in data.chunks(NMAX) {
            for &byte in chunk {
                s1 = s1.wrapping_add(u32::from(byte));
                s2 = s2.wrapping_add(s1);
            }
            s1 %= MOD_ADLER;
            s2 %= MOD_ADLER;
        }
        self.s1 = s1;
        self.s2 = s2;
    }

    /// 内部状態を初期値（`1`）へリセットします。
    pub fn reset(&mut self) {
        self.s1 = 1;
        self.s2 = 0;
    }

    /// 現時点の Adler-32 ハッシュ値を `u32` として返します。
    pub const fn current_hash_u32(&self) -> u32 {
        (self.s2 << 16) | self.s1
    }

    /// 計算を確定して Adler-32 ハッシュ値を返します。
    pub const fn finalize(self) -> u32 {
        self.current_hash_u32()
    }

    /// 指定バイト列全体の Adler-32 ハッシュ値を一括計算します。
    pub fn hash_to_u32(data: &[u8]) -> u32 {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }
}
