use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::{AsyncRead, IoErrorKind, Write};
use dotrs::System::Net::Http::{
    ContentDecoder, Http1Options, HttpClient, HttpError, read_request_head,
};
use dotrs::System::Net::Sockets::{TcpListener, TcpStream};
use dotrs::System::Threading::{Task, block_on};
use dotrs_compression::prelude::{
    CompressionLevel, DeflateContentDecoder, GZipContentDecoder, HttpClientBuilderCompressionExt,
    ZLibContentDecoder, ZstandardContentDecoder, deflate_compress, gzip_compress, zlib_compress,
    zstd_compress,
};

fn build_false_positive_zlib_raw_deflate() -> Vec<u8> {
    // 156B の非圧縮 Deflate ブロック先頭 2B が偶然 [0x78, 0x9C] (ZLib ヘッダ一致) となる有効な Raw Deflate
    let mut out = Vec::with_capacity(163);
    out.push(0x78); // BFINAL=0, BTYPE=00 (非最終 Stored ブロック)
    out.push(0x9C); // LEN 下位バイト = 156
    out.push(0x00); // LEN 上位バイト = 0
    out.push(0x63); // NLEN 下位バイト = !0x9C
    out.push(0xFF); // NLEN 上位バイト = !0x00
    for i in 0..156u8 {
        out.push(i.wrapping_mul(7).wrapping_add(3));
    }
    out.extend_from_slice(&[0x03, 0x00]); // BFINAL=1, BTYPE=01 (空の固定ハフマン終端ブロック)
    out
}

fn feed_chunked(decoder: &mut dyn ContentDecoder, data: &[u8], chunk_sizes: &[usize]) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut idx = 0usize;
    while pos < data.len() {
        let step = chunk_sizes.get(idx).copied().unwrap_or(64).max(1);
        idx = idx.saturating_add(1);
        let end = pos.saturating_add(step).min(data.len());
        let Some(slice) = data.get(pos..end) else {
            return Err(());
        };
        let is_eof = end == data.len();
        let mut local = 0usize;
        while local < slice.len() {
            let sub = slice.get(local..).unwrap_or(&[]);
            let consumed = decoder.decode(sub, &mut out, is_eof).map_err(|_| ())?;
            if consumed == 0 && !is_eof {
                break;
            }
            if consumed == 0 && is_eof {
                return Err(());
            }
            local = local.saturating_add(consumed);
        }
        pos = end;
    }
    if decoder.decode(&[], &mut out, true).map_err(|_| ())? != 0 {
        return Err(());
    }
    Ok(out)
}

fn test_content_decoders_unit_and_fallback() {
    let plain = b"ContentDecoder unit payload 0123456789 repeated repeated!";
    let (Ok(gz), Ok(zl), Ok(raw), Ok(zst)) = (
        gzip_compress(plain, CompressionLevel::Optimal),
        zlib_compress(plain, CompressionLevel::Optimal),
        deflate_compress(plain, CompressionLevel::Optimal),
        zstd_compress(plain, CompressionLevel::Optimal),
    ) else {
        crate::assert_true(false, "HTTP テスト用圧縮生成");
        return;
    };

    let gz_ok = feed_chunked(&mut GZipContentDecoder::new(), &gz, &[1, 2, 13]).as_deref() == Ok(plain.as_slice());
    let zl_ok = feed_chunked(&mut ZLibContentDecoder::new(), &zl, &[1, 1, 7]).as_deref() == Ok(plain.as_slice());
    let df_zl_ok = feed_chunked(&mut DeflateContentDecoder::new(), &zl, &[1, 1, 5]).as_deref() == Ok(plain.as_slice());
    let df_raw_ok = feed_chunked(&mut DeflateContentDecoder::new(), &raw, &[1, 3, 9]).as_deref() == Ok(plain.as_slice());
    let zst_ok = feed_chunked(&mut ZstandardContentDecoder::new(), &zst, &[2, 3, 11]).as_deref() == Ok(plain.as_slice());

    let mut eof_1b = DeflateContentDecoder::new();
    let mut tmp = Vec::new();
    let one_byte_eof_err = eof_1b.decode(&[0x00], &mut tmp, true).is_err();

    let tricky_raw = build_false_positive_zlib_raw_deflate();
    let mut expected_tricky = Vec::with_capacity(156);
    for i in 0..156u8 {
        expected_tricky.push(i.wrapping_mul(7).wrapping_add(3));
    }
    let fallback_whole_ok =
        feed_chunked(&mut DeflateContentDecoder::new(), &tricky_raw, &[tricky_raw.len()]).as_deref()
            == Ok(expected_tricky.as_slice());
    let fallback_1b_ok =
        feed_chunked(&mut DeflateContentDecoder::new(), &tricky_raw, &[1, 1, 2, 16]).as_deref()
            == Ok(expected_tricky.as_slice());

    crate::assert_true(
        gz_ok && zl_ok && df_zl_ok && df_raw_ok && zst_ok && one_byte_eof_err && fallback_whole_ok && fallback_1b_ok,
        "ContentDecoder 1B待機/冪等EOF/ZLib・RawDeflate判別/偽ZLibヘッダフォールバック",
    );
}

fn write_http_response(
    stream: &mut TcpStream,
    content_encoding: Option<&str>,
    body: &[u8],
    chunked: bool,
) -> bool {
    let mut head = String::from("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\n");
    if let Some(enc) = content_encoding {
        head.push_str(&format!("Content-Encoding: {enc}\r\n"));
    }
    if chunked {
        head.push_str("Transfer-Encoding: chunked\r\n\r\n");
    } else {
        head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    }
    if stream.write_all(head.as_bytes()).is_err() {
        return false;
    }
    if !chunked {
        return stream.write_all(body).is_ok() && stream.flush().is_ok();
    }
    let mut pos = 0usize;
    while pos < body.len() {
        let end = pos.saturating_add(19).min(body.len());
        let Some(part) = body.get(pos..end) else {
            return false;
        };
        let hdr = format!("{:x}\r\n", part.len());
        if stream.write_all(hdr.as_bytes()).is_err()
            || stream.write_all(part).is_err()
            || stream.write_all(b"\r\n").is_err()
        {
            return false;
        }
        pos = end;
    }
    stream.write_all(b"0\r\n\r\n").is_ok() && stream.flush().is_ok()
}

fn write_bad_request(stream: &mut TcpStream) {
    let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    let _ = stream.flush();
}

fn test_http_client_accept_encoding_and_roundtrips() {
    let mut large_text = String::with_capacity(14 * 1024);
    for i in 0..320usize {
        large_text.push_str(&format!("[{i:03}] HTTP圧縮展開テスト-日本語UTF8-payload; "));
    }
    let plain_bytes = large_text.as_bytes();

    let (Ok(gz_body), Ok(zlib_body), Ok(raw_body), Ok(zst_body), Ok(multi_body)) = (
        gzip_compress(plain_bytes, CompressionLevel::Optimal),
        zlib_compress(plain_bytes, CompressionLevel::Optimal),
        deflate_compress(plain_bytes, CompressionLevel::Optimal),
        zstd_compress(plain_bytes, CompressionLevel::Optimal),
        gzip_compress(plain_bytes, CompressionLevel::Optimal)
            .and_then(|g| zstd_compress(&g, CompressionLevel::Optimal)),
    ) else {
        crate::assert_true(false, "HTTP ペイロード事前圧縮");
        return;
    };

    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        crate::assert_true(false, "TcpListener::bind");
        return;
    };
    let Ok(addr) = listener.local_addr() else {
        crate::assert_true(false, "TcpListener::local_addr");
        return;
    };

    let srv_gz = gz_body;
    let srv_zlib = zlib_body;
    let srv_raw = raw_body;
    let srv_zst = zst_body;
    let srv_multi = multi_body;

    let server_task = Task::run(move || -> bool {
        let mut all_accept_ok = true;
        for _ in 0..10 {
            let Ok((mut conn, _)) = listener.accept() else {
                return false;
            };
            let mut rbuf = Vec::new();
            let Ok(req) = read_request_head(&mut conn, &mut rbuf, &Http1Options::new()) else {
                return false;
            };
            if req.headers.get("Accept-Encoding") != Some("gzip, deflate, zstd") {
                all_accept_ok = false;
                write_bad_request(&mut conn);
                continue;
            }
            let sent = match req.raw_target.as_str() {
                "/gzip" => write_http_response(&mut conn, Some("gzip"), &srv_gz, false),
                "/deflate-zlib" => write_http_response(&mut conn, Some("deflate"), &srv_zlib, false),
                "/deflate-raw" => write_http_response(&mut conn, Some("deflate"), &srv_raw, false),
                "/zstd" => write_http_response(&mut conn, Some("zstd"), &srv_zst, false),
                "/multi-chunked" => {
                    write_http_response(&mut conn, Some("gzip, zstd"), &srv_multi, true)
                }
                _ => {
                    write_bad_request(&mut conn);
                    false
                }
            };
            if !sent {
                return false;
            }
        }
        all_accept_ok
    });

    let Ok(builder) = HttpClient::builder().register_compression_decoders() else {
        crate::assert_true(false, "register_compression_decoders");
        return;
    };
    let client = builder.build();
    let base = format!("http://{addr}");

    let routes = ["/gzip", "/deflate-zlib", "/deflate-raw", "/zstd", "/multi-chunked"];
    let mut sync_ok = true;
    for path in routes {
        let url = format!("{base}{path}");
        if client.get_string(&url).ok().as_deref() != Some(large_text.as_str()) {
            sync_ok = false;
            break;
        }
    }

    let async_ok = block_on(async {
        for path in routes {
            let url = format!("{base}{path}");
            let Ok(mut stream) = client.get_stream_async(&url).await else {
                return false;
            };
            let mut out = String::new();
            if stream.read_to_string_async(&mut out).await.is_err() || out != large_text {
                return false;
            }
        }
        true
    });

    let server_ok = block_on(server_task);
    crate::assert_true(
        sync_ok && async_ok && server_ok,
        "HttpClient Accept-Encoding(gzip, deflate, zstd)・全圧縮/多段chunked 同期/ストリーム復元",
    );
}

fn test_http_client_corrupt_truncated_and_body_too_large() {
    let Ok(mut corrupt_gz) = gzip_compress(b"corrupt body verification text", CompressionLevel::Optimal) else {
        return;
    };
    let last_idx = corrupt_gz.len().saturating_sub(1);
    if let Some(slot) = corrupt_gz.get_mut(last_idx) {
        *slot ^= 0xFF;
    }

    let Ok(full_zst) = zstd_compress(&vec![b'Z'; 4096], CompressionLevel::Optimal) else {
        return;
    };
    let trunc_len = (full_zst.len() / 2).max(4);
    let trunc_zst = full_zst.get(..trunc_len).unwrap_or(&[]).to_vec();

    let bomb_plain = vec![0u8; 32 * 1024];
    let (Ok(bomb_gz), Ok(bomb_zst)) = (
        gzip_compress(&bomb_plain, CompressionLevel::Optimal),
        zstd_compress(&bomb_plain, CompressionLevel::Optimal),
    ) else {
        return;
    };

    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        crate::assert_true(false, "TcpListener::bind error cases");
        return;
    };
    let Ok(addr) = listener.local_addr() else {
        return;
    };

    let server_task = Task::run(move || -> bool {
        for _ in 0..4 {
            let Ok((mut conn, _)) = listener.accept() else {
                return false;
            };
            let mut rbuf = Vec::new();
            let Ok(req) = read_request_head(&mut conn, &mut rbuf, &Http1Options::new()) else {
                return false;
            };
            let _ = match req.raw_target.as_str() {
                "/corrupt-gzip" => write_http_response(&mut conn, Some("gzip"), &corrupt_gz, false),
                "/truncated-zstd" => write_http_response(&mut conn, Some("zstd"), &trunc_zst, false),
                "/bomb-sync" => write_http_response(&mut conn, Some("gzip"), &bomb_gz, false),
                "/bomb-stream" => write_http_response(&mut conn, Some("zstd"), &bomb_zst, false),
                _ => {
                    write_bad_request(&mut conn);
                    false
                }
            };
        }
        true
    });

    let Ok(builder) = HttpClient::builder()
        .http1_options(Http1Options::new().with_max_body_bytes(4096))
        .register_compression_decoders()
    else {
        return;
    };
    let client = builder.build();
    let base = format!("http://{addr}");

    let corrupt_err = client.get_string(&format!("{base}/corrupt-gzip")).is_err();
    let trunc_err = client.get_string(&format!("{base}/truncated-zstd")).is_err();
    let bomb_sync_err = matches!(
        client.get_string(&format!("{base}/bomb-sync")),
        Err(HttpError::BodyTooLarge)
    );
    let bomb_stream_err = block_on(async {
        let Ok(mut stream) = client.get_stream_async(&format!("{base}/bomb-stream")).await else {
            return false;
        };
        let mut s = String::new();
        matches!(stream.read_to_string_async(&mut s).await, Err(ref e) if e.kind() == IoErrorKind::InvalidData)
    });

    let server_ok = block_on(server_task);
    crate::assert_true(
        corrupt_err && trunc_err && bomb_sync_err && bomb_stream_err && server_ok,
        "HttpClient 破損GZip/途切れZstd拒否・max_body_bytes(4096) 展開爆弾遮断(同期/非同期)",
    );
}

pub fn run() {
    test_content_decoders_unit_and_fallback();
    test_http_client_accept_encoding_and_roundtrips();
    test_http_client_corrupt_truncated_and_body_too_large();
}
