//! DxLib's LZSS and Huffman codecs: decoding hostile streams, and encoding the input so that it decodes back.
//! Wolf's LZ4 compressor, likewise, against the reference decoder.

use fenriir::{
    dxa::{huffman, lzss},
    rpg::lz4,
};

/// Encoding is far slower than decoding, so larger outputs are not packed again.
const MAX_SIZE: usize = 1 << 16;

/// Where LZ4 switches to the large-input match table: 64 KiB plus its `MF_LIMIT - 1`.
const LZ4_LARGE: usize = (1 << 16) + 11;

fn main() {
    afl::fuzz!(|data: &[u8]| {
        if let Ok(decoded) = lzss::decode(data)
            && decoded.len() <= MAX_SIZE
        {
            lzss_round_trip(&decoded, false);
        }
        if let Ok(decoded) = huffman::decode(data)
            && decoded.len() <= MAX_SIZE
        {
            huffman_round_trip(&decoded);
        }

        lzss_round_trip(data, data.len() % 2 == 0 && data.len() <= 4096);
        huffman_round_trip(data);
        lz4_round_trip(data);
        // Past 64 KiB the compressor hashes differently; one input in 16 is tiled past that.
        if !data.is_empty() && data.len() % 16 == 0 {
            lz4_round_trip(&data.repeat(LZ4_LARGE.div_ceil(data.len())));
        }
    });
}

fn lzss_round_trip(data: &[u8], max_press: bool) {
    let back = lzss::decode(&lzss::encode(data, max_press)).expect("own LZSS stream decodes");
    assert!(back == data, "LZSS round trip");
}

fn huffman_round_trip(data: &[u8]) {
    let back = huffman::decode(&huffman::encode(data)).expect("own Huffman stream decodes");
    assert!(back == data, "Huffman round trip");
}

fn lz4_round_trip(data: &[u8]) {
    let back = lz4_flex::block::decompress(&lz4::compress(data), data.len()).expect("own LZ4 block decodes");
    assert!(back == data, "LZ4 round trip");
}
