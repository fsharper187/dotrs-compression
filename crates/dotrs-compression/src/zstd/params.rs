use crate::common::CompressionLevel;

/// Zstandard エンコーダの探索戦略種別（RFC 8878 圧縮レベル 1〜22 対応）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ZstdStrategy {
    Fast,
    DoubleFast,
    Greedy,
    Lazy,
    Lazy2,
    BtLazy2,
    BtOpt,
    BtUltra,
}

/// Zstandard エンコーダのレベル別内部チューニングパラメータ
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ZstdParams {
    pub(crate) strategy: ZstdStrategy,
    pub(crate) window_log: u8,
    pub(crate) hash_log: u8,
    pub(crate) chain_log: u8,
    pub(crate) search_log: u8,
    pub(crate) min_match: u8,
    pub(crate) target_len: u16,
}

impl ZstdParams {
    const fn entry(
        strategy: ZstdStrategy,
        window_log: u8,
        hash_log: u8,
        chain_log: u8,
        search_log: u8,
        min_match: u8,
        target_len: u16,
    ) -> Self {
        Self {
            strategy,
            window_log,
            hash_log,
            chain_log,
            search_log,
            min_match,
            target_len,
        }
    }

    /// 数値圧縮レベル（`1..=22` へクランプ）に対応する `ZstdParams` を返します。
    pub(crate) const fn for_level(level: i32) -> Self {
        let clamped = if level <= 1 {
            1
        } else if level >= 22 {
            22
        } else {
            level
        };
        match clamped {
            1 => Self::entry(ZstdStrategy::Fast, 19, 14, 0, 1, 5, 0),
            2 => Self::entry(ZstdStrategy::Fast, 19, 15, 0, 1, 5, 0),
            3 => Self::entry(ZstdStrategy::DoubleFast, 20, 15, 15, 1, 5, 0),
            4 => Self::entry(ZstdStrategy::DoubleFast, 20, 16, 16, 1, 4, 0),
            5 => Self::entry(ZstdStrategy::Greedy, 20, 16, 16, 2, 4, 0),
            6 => Self::entry(ZstdStrategy::Lazy, 21, 16, 16, 3, 4, 0),
            7 => Self::entry(ZstdStrategy::Lazy, 21, 17, 17, 4, 4, 0),
            8 => Self::entry(ZstdStrategy::Lazy2, 21, 17, 17, 5, 3, 0),
            9 => Self::entry(ZstdStrategy::Lazy2, 22, 18, 18, 6, 3, 0),
            10 => Self::entry(ZstdStrategy::BtLazy2, 22, 18, 18, 6, 3, 0),
            11 => Self::entry(ZstdStrategy::BtLazy2, 22, 19, 19, 7, 3, 0),
            12 => Self::entry(ZstdStrategy::BtLazy2, 22, 19, 19, 8, 3, 0),
            13 => Self::entry(ZstdStrategy::BtOpt, 22, 19, 19, 6, 3, 32),
            14 => Self::entry(ZstdStrategy::BtOpt, 22, 20, 20, 7, 3, 48),
            15 => Self::entry(ZstdStrategy::BtOpt, 23, 20, 20, 7, 3, 64),
            16 => Self::entry(ZstdStrategy::BtOpt, 23, 20, 20, 8, 3, 96),
            17 => Self::entry(ZstdStrategy::BtOpt, 23, 21, 21, 8, 3, 128),
            18 => Self::entry(ZstdStrategy::BtUltra, 23, 21, 21, 8, 3, 256),
            19 => Self::entry(ZstdStrategy::BtUltra, 23, 21, 21, 9, 3, 512),
            20 => Self::entry(ZstdStrategy::BtUltra, 23, 22, 22, 9, 3, 640),
            21 => Self::entry(ZstdStrategy::BtUltra, 23, 22, 22, 10, 3, 768),
            _ => Self::entry(ZstdStrategy::BtUltra, 23, 22, 22, 10, 3, 999),
        }
    }
}

/// Zstandard エンコーダの動作オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZstdEncoderOptions {
    /// 圧縮レベル設定（既定: `CompressionLevel::Optimal`）
    pub level: CompressionLevel,
    /// フレーム末尾へ xxHash64 下位 32bit チェックサムを付与するかどうか
    pub checksum: bool,
    /// 明示的に上書きするウィンドウログ（`10..=30` にクランプ、`None` はレベル既定値）
    pub window_log: Option<u8>,
    /// 事前判明している元データ全体サイズ（フレームヘッダの `Frame_Content_Size` 出力用）
    pub pledged_size: Option<u64>,
}

impl Default for ZstdEncoderOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl ZstdEncoderOptions {
    /// 既定値（`CompressionLevel::Optimal`・チェックサム無効）のオプションを生成します。
    pub const fn new() -> Self {
        Self {
            level: CompressionLevel::Optimal,
            checksum: false,
            window_log: None,
            pledged_size: None,
        }
    }

    /// 圧縮レベルを設定します。
    pub const fn with_level(mut self, level: CompressionLevel) -> Self {
        self.level = level;
        self
    }

    /// xxHash64 チェックサム出力の有無を設定します。
    pub const fn with_checksum(mut self, checksum: bool) -> Self {
        self.checksum = checksum;
        self
    }

    /// ウィンドウログ上書き値（`None` で自動）を設定します。
    pub const fn with_window_log(mut self, window_log: Option<u8>) -> Self {
        self.window_log = window_log;
        self
    }

    /// 事前判明している入力総サイズ（`Frame_Content_Size`）を設定します。
    pub const fn with_pledged_size(mut self, pledged_size: Option<u64>) -> Self {
        self.pledged_size = pledged_size;
        self
    }

    /// 現在の設定を反映した有効 `ZstdParams` を解決します。
    pub(crate) const fn effective_params(&self) -> ZstdParams {
        let mut params = ZstdParams::for_level(self.level.to_zstd_level());
        if let Some(wl) = self.window_log {
            params.window_log = if wl < 10 {
                10
            } else if wl > 30 {
                30
            } else {
                wl
            };
        }
        params
    }
}
