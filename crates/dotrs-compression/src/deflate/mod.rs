pub use adler32::Adler32;
pub use deflate_enc::{DeflateEncoder, deflate_compress};
pub use inflate::{DeflateDecoder, deflate_decompress};
pub use stream::{DeflateStream, ZLibStream};
pub use zlib::{ZLibDecoder, ZLibEncoder, zlib_compress, zlib_decompress};

pub(crate) mod adler32;
pub(crate) mod deflate_enc;
pub(crate) mod huffman;
pub(crate) mod inflate;
pub(crate) mod lz77;
pub(crate) mod stream;
pub(crate) mod tables;
pub(crate) mod zlib;
