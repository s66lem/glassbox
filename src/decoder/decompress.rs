use crate::types::PayloadEncoding;
use anyhow::{bail, Result};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use std::io::Read;

pub struct DecompressResult {
    pub bytes: Vec<u8>,
    pub encodings: Vec<PayloadEncoding>,
    pub warnings: Vec<String>,
}

fn is_gzip_magic(buf: &[u8]) -> bool {
    buf.len() >= 2 && buf[0] == 0x1f && buf[1] == 0x8b
}

fn is_zstd_magic(buf: &[u8]) -> bool {
    buf.len() >= 4 && buf[0] == 0x28 && buf[1] == 0xb5 && buf[2] == 0x2f && buf[3] == 0xfd
}

const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENCODING_DEPTH: usize = 4;

fn read_bounded<R: Read>(mut reader: R) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    reader
        .by_ref()
        .take((MAX_DECOMPRESSED_BYTES + 1) as u64)
        .read_to_end(&mut out)?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        bail!("Decompressed payload exceeds {MAX_DECOMPRESSED_BYTES}-byte safety limit");
    }
    Ok(out)
}

fn gunzip(buf: &[u8]) -> Result<Vec<u8>> {
    read_bounded(GzDecoder::new(buf))
}

fn inflate(buf: &[u8]) -> Result<Vec<u8>> {
    if let Ok(out) = read_bounded(ZlibDecoder::new(buf)) {
        return Ok(out);
    }
    read_bounded(DeflateDecoder::new(buf))
}

fn unbrotli(buf: &[u8]) -> Result<Vec<u8>> {
    read_bounded(brotli::Decompressor::new(buf, 4096))
}

fn unzstd(buf: &[u8]) -> Result<Vec<u8>> {
    let decoder = ruzstd::StreamingDecoder::new(buf)
        .map_err(|e| anyhow::anyhow!("zstd header error: {e}"))?;
    read_bounded(decoder)
}

fn decompress_single(buf: &[u8], enc: &str) -> Result<(Vec<u8>, PayloadEncoding)> {
    match enc {
        "gzip" | "x-gzip" => Ok((gunzip(buf)?, PayloadEncoding::Gzip)),
        "deflate" => Ok((inflate(buf)?, PayloadEncoding::Deflate)),
        "br" => Ok((unbrotli(buf)?, PayloadEncoding::Br)),
        "zstd" => Ok((unzstd(buf)?, PayloadEncoding::Zstd)),
        "identity" | "" => Ok((buf.to_vec(), PayloadEncoding::Identity)),
        other => bail!("Unsupported Content-Encoding: {other}"),
    }
}

pub fn decompress_payload(raw: &[u8], content_encoding_header: Option<&str>) -> DecompressResult {
    if raw.is_empty() {
        return DecompressResult {
            bytes: Vec::new(),
            encodings: vec![PayloadEncoding::Identity],
            warnings: Vec::new(),
        };
    }

    let mut current = raw.to_vec();
    let mut encodings = Vec::new();
    let mut warnings = Vec::new();

    let declared: Vec<String> = content_encoding_header
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    if !declared.is_empty() {
        if declared.len() > MAX_ENCODING_DEPTH {
            warnings.push(format!(
                "Content-Encoding chain depth ({}) exceeds safety limit ({MAX_ENCODING_DEPTH})",
                declared.len()
            ));
        }
        // HTTP Content-Encoding lists encodings in order applied; unwind in reverse up to depth cap.
        for enc in declared.iter().rev().take(MAX_ENCODING_DEPTH) {
            match decompress_single(&current, enc) {
                Ok((out, resolved)) => {
                    current = out;
                    if resolved != PayloadEncoding::Identity {
                        encodings.push(resolved);
                    }
                }
                Err(err) => {
                    warnings.push(format!("Failed to decompress {enc}: {err}"));
                    encodings.push(PayloadEncoding::Unknown);
                    break;
                }
            }
        }
    } else if is_gzip_magic(&current) {
        if let Ok(out) = gunzip(&current) {
            current = out;
            encodings.push(PayloadEncoding::Gzip);
        }
    } else if is_zstd_magic(&current) {
        if let Ok(out) = unzstd(&current) {
            current = out;
            encodings.push(PayloadEncoding::Zstd);
        }
    }

    if encodings.is_empty() {
        encodings.push(PayloadEncoding::Identity);
    }

    DecompressResult {
        bytes: current,
        encodings,
        warnings,
    }
}
