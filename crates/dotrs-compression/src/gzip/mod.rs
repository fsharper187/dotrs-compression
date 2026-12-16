pub use codec::{GZipDecoder, GZipEncoder};
pub use header::GZipHeader;
pub use stream::{GZipStream, gzip_compress, gzip_decompress};

pub(crate) mod codec;
pub(crate) mod header;
pub(crate) mod stream;
