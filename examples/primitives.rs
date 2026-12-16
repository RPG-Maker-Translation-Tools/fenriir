use fenriir::{
    crypt::{datadecrypt::v2_0, sha512},
    dxa::{huffman, lzss},
    rng::MsvcRand,
    rpg::lz4,
};

fn main() {
    let mut rng = MsvcRand::new(1);
    let seeds = std::array::from_fn(|_| rng.next_u8());
    let mut data = *b"Wolf 2.x payload";
    let original = sha512::hash(&data);
    let packed = huffman::encode(&lzss::encode(&data, false));
    let restored = lzss::decode(&huffman::decode(&packed).unwrap()).unwrap();
    assert_eq!(restored, data);
    assert_eq!(sha512::hash(&restored), original);
    assert!(lz4::compress(&data).len() <= lz4::compress_bound(data.len()));

    v2_0::encrypt(&mut data, seeds);
    assert_ne!(&data, b"Wolf 2.x payload");
    v2_0::decrypt(&mut data, seeds);
    assert_eq!(&data, b"Wolf 2.x payload");
}
