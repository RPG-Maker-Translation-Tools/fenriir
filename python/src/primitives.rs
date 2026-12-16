//! Expose the generators, ciphers and codecs used by Wolf.
//!
//! ```python
//! from fenriir.rng import MsvcRand
//! rng = MsvcRand(1)
//! print(rng.next_u8())
//! ```

use super::*;

#[pyclass(module = "fenriir.crypt.customrng")]
pub struct RngData(Option<Box<crypt::customrng::RngData>>);

impl RngData {
    fn state(&self) -> PyResult<&crypt::customrng::RngData> {
        self.0
            .as_deref()
            .ok_or_else(|| PyRuntimeError::new_err("rng state missing"))
    }
    fn state_mut(&mut self) -> PyResult<&mut crypt::customrng::RngData> {
        self.0
            .as_deref_mut()
            .ok_or_else(|| PyRuntimeError::new_err("rng state missing"))
    }
}

fn with_rng<T: Send>(
    py: Python<'_>,
    mut rd: PyRefMut<'_, RngData>,
    f: impl FnOnce(&mut crypt::customrng::RngData) -> T + Send,
) -> PyResult<T> {
    let mut state = rd
        .0
        .take()
        .ok_or_else(|| PyRuntimeError::new_err("rng state missing"))?;
    let out = py.detach(|| f(&mut state));
    rd.0 = Some(state);
    Ok(out)
}

#[pymethods]
impl RngData {
    #[new]
    fn new() -> Self {
        Self(Some(Box::new(crypt::customrng::RngData::new())))
    }
    #[classattr]
    const INNER_LEN: usize = crypt::customrng::RngData::INNER_LEN;
    #[classattr]
    const OUTER_LEN: usize = crypt::customrng::RngData::OUTER_LEN;
    #[classattr]
    const DATA_LEN: usize = crypt::customrng::RngData::DATA_LEN;
    #[getter]
    fn data(&self, py: Python<'_>) -> PyResult<Object> {
        self.state()?.data.put(py)
    }
    #[setter]
    fn set_data(&mut self, value: &Arg<'_>) -> PyResult<()> {
        self.state_mut()?.data = Model::get(value)?;
        Ok(())
    }
    #[getter]
    fn seed1(&self) -> PyResult<u32> {
        Ok(self.state()?.seed1)
    }
    #[setter]
    fn set_seed1(&mut self, value: u32) -> PyResult<()> {
        self.state_mut()?.seed1 = value;
        Ok(())
    }
    #[getter]
    fn seed2(&self) -> PyResult<u32> {
        Ok(self.state()?.seed2)
    }
    #[setter]
    fn set_seed2(&mut self, value: u32) -> PyResult<()> {
        self.state_mut()?.seed2 = value;
        Ok(())
    }
    #[getter]
    fn counter(&self) -> PyResult<u32> {
        Ok(self.state()?.counter)
    }
    #[setter]
    fn set_counter(&mut self, value: u32) -> PyResult<()> {
        self.state_mut()?.counter = value;
        Ok(())
    }
}
#[pyclass(module = "fenriir.crypt.chacha20")]
pub struct Cipher(crypt::chacha20::Cipher);
#[pymethods]
impl Cipher {
    #[new]
    fn new(key: &[u8], nonce: &[u8]) -> PyResult<Self> {
        Ok(Self(crypt::chacha20::Cipher::new(fixed(key)?, fixed(nonce)?)))
    }
    fn apply_at(&mut self, py: Python<'_>, pos: u64, mut data: Vec<u8>) -> Vec<u8> {
        py.detach(|| self.0.apply_at(pos, &mut data));
        data
    }
}
#[pyclass(module = "fenriir.rng")]
pub struct MsvcRand(rng::MsvcRand);
#[pymethods]
impl MsvcRand {
    #[new]
    const fn new(seed: u32) -> Self {
        Self(rng::MsvcRand::new(seed))
    }
    const fn next(&mut self) -> u32 {
        self.0.next()
    }
    const fn next_u8(&mut self) -> u8 {
        self.0.next_u8()
    }
    const fn next_shr12(&mut self) -> u8 {
        self.0.next_shr12()
    }
    fn xor(&mut self, py: Python<'_>, mut data: Vec<u8>) -> Vec<u8> {
        py.detach(|| self.0.xor(&mut data));
        data
    }
}
#[pyclass(module = "fenriir.rng")]
pub struct Mt19937(rng::Mt19937);
#[pymethods]
impl Mt19937 {
    #[new]
    fn new(seed: u32) -> Self {
        Self(rng::Mt19937::new(seed))
    }
    fn next(&mut self) -> u32 {
        self.0.next()
    }
}
#[pyclass(module = "fenriir.rng")]
pub struct XorShift32(rng::XorShift32);
#[pymethods]
impl XorShift32 {
    #[new]
    const fn new(seed: u32) -> Self {
        Self(rng::XorShift32::new(seed))
    }
    const fn next(&mut self) -> u32 {
        self.0.next()
    }
}
#[pyfunction]
pub fn crypt_customrng_a_lot_of_rng_stuff(
    py: Python<'_>,
    mut rd: PyRefMut<'_, RngData>,
    a2: u32,
    a3: u32,
    idx: usize,
    crypt_data: &[u8],
) -> PyResult<Object> {
    let mut crypt_data = *fixed(crypt_data)?;
    if idx >= crypt::customrng::RngData::DATA_LEN {
        return Err(PyIndexError::new_err("crypt_data index"));
    }
    crypt::customrng::a_lot_of_rng_stuff(rd.state_mut()?, a2, a3, idx, &mut crypt_data);
    crypt_data.put(py)
}
#[pyfunction]
pub fn crypt_keystream_aes_key_gen(
    py: Python<'_>,
    mut rd: PyRefMut<'_, RngData>,
    seed_bytes: &[u8],
    round_key: &[u8],
) -> PyResult<Object> {
    let mut round_key = *fixed(round_key)?;
    crypt::keystream::aes_key_gen(rd.state_mut()?, *fixed(seed_bytes)?, &mut round_key);
    round_key.put(py)
}
#[pyfunction]
pub fn dxa_key_apply(py: Python<'_>, data: &[u8], key: &[u8], position: u64) -> PyResult<Object> {
    let mut data = data.to_vec();
    py.detach(|| dxa::key::apply(&mut data, key, position));
    data.put(py)
}
#[pyfunction]
pub fn crypt_keystream_apply(
    py: Python<'_>,
    key: &[u8],
    data: &[u8],
    start: i64,
    crypt_version: u16,
) -> PyResult<Object> {
    let key = *fixed(key)?;
    let mut data = data.to_vec();
    py.detach(|| crypt::keystream::apply(&key, &mut data, start, crypt_version));
    data.put(py)
}
#[pyfunction]
pub fn crypt_dxarckey_cc2_calc_dyn(py: Python<'_>, carrier_len: u32) -> PyResult<Object> {
    let value = crypt::dxarckey::cc2::calc_dyn(carrier_len);
    value.put(py)
}
#[pyfunction]
pub fn crypt_sha512_calc_dyn_salt(py: Python<'_>, data: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| crypt::sha512::calc_dyn_salt(data));
    value.put(py)
}
#[pyfunction]
pub fn crypt_dxarckey_cc2_calc_key(py: Python<'_>, carrier_len: u32) -> PyResult<Object> {
    let value = py.detach(|| crypt::dxarckey::cc2::calc_key(carrier_len));
    value.put(py)
}
#[pyfunction]
pub fn crypt_protkey_calc_key(py: Python<'_>, data: &[u8], rd: PyRefMut<'_, RngData>) -> PyResult<Object> {
    let mut data = data.to_vec();
    let value = with_rng(py, rd, |state| crypt::protkey::calc_key(&mut data, state))?;
    (data.put(py)?, value.put(py)?).into_py_any(py)
}
#[pyfunction]
pub fn crypt_dxarckey_v2_calc_key(py: Python<'_>, data: &[u8], rd: PyRefMut<'_, RngData>) -> PyResult<Object> {
    let mut data = data.to_vec();
    let value = with_rng(py, rd, |state| crypt::dxarckey::v2::calc_key(&mut data, state))?;
    (data.put(py)?, value.put(py)?).into_py_any(py)
}
#[pyfunction]
pub fn crypt_keystream_calc_salt(py: Python<'_>, s: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| crypt::keystream::calc_salt(s));
    value.put(py)
}
#[pyfunction]
pub fn crypt_customrng_chain(py: Python<'_>, rd: PyRefMut<'_, RngData>, data: &Arg<'_>) -> PyResult<Object> {
    let mut data = Model::get(data)?;
    with_rng(py, rd, |state| crypt::customrng::chain(state, &mut data))?;
    data.put(py)
}
#[pyfunction]
pub fn rpg_lz4_compress(py: Python<'_>, src: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| rpg::lz4::compress(src));
    value.put(py)
}
#[pyfunction]
pub fn rpg_lz4_compress_bound(py: Python<'_>, len: usize) -> PyResult<Object> {
    let value = rpg::lz4::compress_bound(len);
    value.put(py)
}
#[pyfunction]
pub fn dxa_key_crc32(py: Python<'_>, data: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| dxa::key::crc32(data));
    value.put(py)
}
#[pyfunction]
pub fn dxa_key_create_v5(py: Python<'_>, source: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| dxa::key::create_v5(source));
    value.put(py)
}
#[pyfunction]
pub fn dxa_key_create_v8(py: Python<'_>, source: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| dxa::key::create_v8(source));
    value.put(py)
}
#[pyfunction]
pub fn crypt_keystream_crypt_addresses(
    py: Python<'_>,
    data: &[u8],
    key: &[u8],
    crypt_version: u16,
) -> PyResult<Object> {
    let mut data = data.to_vec();
    if data.len() < 40 {
        return Err(invalid("expected at least 40 bytes"));
    }
    crypt::keystream::crypt_addresses(&mut data, fixed(key)?, crypt_version);
    data.put(py)
}
#[pyfunction]
pub fn crypt_aes_ctr_xcrypt(py: Python<'_>, data: &[u8], round_key: &[u8]) -> PyResult<Object> {
    let mut data = data.to_vec();
    let mut round_key = *fixed(round_key)?;
    py.detach(|| crypt::aes::ctr_xcrypt(&mut data, &mut round_key));
    (data.put(py)?, round_key.put(py)?).into_py_any(py)
}
#[pyfunction]
pub fn crypt_customrng_custom_rng1(py: Python<'_>, mut rd: PyRefMut<'_, RngData>) -> PyResult<Object> {
    let value = crypt::customrng::custom_rng1(rd.state_mut()?);
    value.put(py)
}
#[pyfunction]
pub fn crypt_customrng_custom_rng2(py: Python<'_>, mut rd: PyRefMut<'_, RngData>) -> PyResult<Object> {
    let value = crypt::customrng::custom_rng2(rd.state_mut()?);
    value.put(py)
}
#[pyfunction]
pub fn crypt_customrng_custom_rng3(py: Python<'_>, mut rd: PyRefMut<'_, RngData>) -> PyResult<Object> {
    let value = crypt::customrng::custom_rng3(rd.state_mut()?);
    value.put(py)
}
#[pyfunction]
pub fn wolfx_data_offset(py: Python<'_>, static_blob: &[u8]) -> PyResult<Object> {
    let value = wolfx::data_offset(fixed(static_blob)?);
    value.put(py)
}
#[pyfunction]
pub fn dxa_lzss_decode(py: Python<'_>, src: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| dxa::lzss::decode(src)).checked()?;
    value.put(py)
}
#[pyfunction]
pub fn dxa_huffman_decode(py: Python<'_>, press: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| dxa::huffman::decode(press)).checked()?;
    value.put(py)
}
#[pyfunction]
pub fn dxa_huffman_decoded_size(py: Python<'_>, press: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| dxa::huffman::decoded_size(press)).checked()?;
    value.put(py)
}
#[pyfunction]
pub fn dxa_lzss_decoded_size(py: Python<'_>, src: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| dxa::lzss::decoded_size(src)).checked()?;
    value.put(py)
}
#[pyfunction]
pub fn crypt_datadecrypt_v3_3_decrypt(
    py: Python<'_>,
    data: &[u8],
    rd: PyRefMut<'_, RngData>,
    seed_indices: [usize; 3],
) -> PyResult<Object> {
    crate::coder::check_seeds(seed_indices)?;
    let mut data = data.to_vec();
    let value = with_rng(py, rd, |state| {
        crypt::datadecrypt::v3_3::decrypt(&mut data, state, seed_indices)
    })?;
    (data.put(py)?, value.put(py)?).into_py_any(py)
}
#[pyfunction]
pub fn wolfx_decrypt(py: Python<'_>, enc: &[u8], key: &[u8], magic_str: &[u8], magic_int: u32) -> PyResult<Object> {
    let value = py.detach(|| wolfx::decrypt(enc, key, magic_str, magic_int)).checked()?;
    value.put(py)
}
#[pyfunction]
pub fn crypt_dxarckey_v2_decrypt(py: Python<'_>, data: &[u8], rd: PyRefMut<'_, RngData>) -> PyResult<Object> {
    let mut data = data.to_vec();
    let value = with_rng(py, rd, |state| crypt::dxarckey::v2::decrypt(&mut data, state))?;
    (data.put(py)?, value.put(py)?).into_py_any(py)
}
#[pyfunction]
pub fn crypt_datadecrypt_v3_5_decrypt(py: Python<'_>, data: &[u8], kind: &Arg<'_>) -> PyResult<Object> {
    let mut data = data.to_vec();
    let kind = crypt::datadecrypt::v3_5::FileKind::get(kind)?;
    let value = py.detach(|| crypt::datadecrypt::v3_5::decrypt(&mut data, kind));
    (data.put(py)?, value.put(py)?).into_py_any(py)
}
#[pyfunction]
pub fn crypt_datadecrypt_v2_0_decrypt(py: Python<'_>, data: &[u8], seeds: &[u8]) -> PyResult<Object> {
    let seeds = *fixed(seeds)?;
    let mut data = data.to_vec();
    py.detach(|| crypt::datadecrypt::v2_0::decrypt(&mut data, seeds));
    data.put(py)
}
#[pyfunction]
pub fn wolfx_decrypt_blob(py: Python<'_>, seed: u32, static_blob: &[u8]) -> PyResult<Object> {
    let value = wolfx::decrypt_blob(seed, fixed(static_blob)?);
    value.put(py)
}
#[pyfunction]
pub fn crypt_sha512_digest(py: Python<'_>, hash: [u64; 8]) -> PyResult<Object> {
    let value = py.detach(|| crypt::sha512::digest(&hash));
    value.put(py)
}
#[pyfunction]
pub fn pro_dxarc_key(py: Python<'_>, carrier: &[u8]) -> PyResult<Object> {
    let mut carrier = carrier.to_vec();
    let value = py.detach(|| pro::dxarc_key(&mut carrier)).checked()?;
    (carrier.put(py)?, value.put(py)?).into_py_any(py)
}
#[pyfunction]
pub fn dxa_lzss_encode(py: Python<'_>, src: &[u8], max_press: bool) -> PyResult<Object> {
    let value = py.detach(|| dxa::lzss::encode(src, max_press));
    value.put(py)
}
#[pyfunction]
pub fn dxa_huffman_encode(py: Python<'_>, src: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| dxa::huffman::encode(src));
    value.put(py)
}
#[pyfunction]
pub fn crypt_datadecrypt_v3_5_encrypt(py: Python<'_>, data: &[u8], kind: &Arg<'_>) -> PyResult<Object> {
    let mut data = data.to_vec();
    let kind = crypt::datadecrypt::v3_5::FileKind::get(kind)?;
    let value = py.detach(|| crypt::datadecrypt::v3_5::encrypt(&mut data, kind));
    (data.put(py)?, value.put(py)?).into_py_any(py)
}
#[pyfunction]
pub fn crypt_datadecrypt_v2_0_encrypt(py: Python<'_>, data: &[u8], seeds: &[u8]) -> PyResult<Object> {
    let seeds = *fixed(seeds)?;
    let mut data = data.to_vec();
    py.detach(|| crypt::datadecrypt::v2_0::encrypt(&mut data, seeds));
    data.put(py)
}
#[pyfunction]
pub fn crypt_datadecrypt_v3_3_encrypt(
    py: Python<'_>,
    data: &[u8],
    rd: PyRefMut<'_, RngData>,
    seed_indices: [usize; 3],
) -> PyResult<Object> {
    crate::coder::check_seeds(seed_indices)?;
    let mut data = data.to_vec();
    let value = with_rng(py, rd, |state| {
        crypt::datadecrypt::v3_3::encrypt(&mut data, state, seed_indices)
    })?;
    (data.put(py)?, value.put(py)?).into_py_any(py)
}
#[pyfunction]
pub fn pro_find_k(py: Python<'_>, stored_hash: &[u8], key: &[u8], static_salt: &[u8]) -> PyResult<Object> {
    let hash = fixed(stored_hash)?;
    let value = py.detach(|| pro::find_k(hash, key, static_salt));
    value.put(py)
}
#[pyfunction]
pub fn pro_find_k_in_file(py: Python<'_>, decrypted: &[u8], kind: &Arg<'_>, key: &[u8]) -> PyResult<Object> {
    let kind = crypt::datadecrypt::v3_5::FileKind::get(kind)?;
    let value = py.detach(|| pro::find_k_in_file(decrypted, kind, key));
    value.put(py)
}
#[pyfunction]
pub fn crypt_protkey_find_key(py: Python<'_>, blob: &[u8]) -> PyResult<Object> {
    let value = crypt::protkey::find_key(fixed(blob)?);
    value.put(py)
}
#[pyfunction]
pub fn wolfx_fnv1(py: Python<'_>, data: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| wolfx::fnv1(data));
    value.put(py)
}
#[pyfunction]
pub fn pro_unprotect_game_dat_update_size(py: Python<'_>, data: &[u8], old_size: u32) -> PyResult<Object> {
    let mut data = data.to_vec();
    py.detach(|| pro::unprotect::game_dat_update_size(&mut data, old_size))
        .checked()?;
    data.put(py)
}
#[pyfunction]
pub fn rng_gen_mt_seed(py: Python<'_>, seeds: &[u8]) -> PyResult<Object> {
    let value = rng::gen_mt_seed(*fixed(seeds)?);
    value.put(py)
}
#[pyfunction]
pub fn crypt_sha512_hash(py: Python<'_>, msg: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| crypt::sha512::hash(msg));
    value.put(py)
}
#[pyfunction]
pub fn crypt_datadecrypt_v3_3_init(py: Python<'_>, data: &[u8], seed_indices: [usize; 3]) -> PyResult<Object> {
    crate::coder::check_seeds(seed_indices)?;
    let mut data = data.to_vec();
    let value = py.detach(|| crypt::datadecrypt::v3_3::init(&mut data, seed_indices));
    (data.put(py)?, value.put(py)?).into_py_any(py)
}
#[pyfunction]
pub fn crypt_dxarckey_v2_init(py: Python<'_>, data: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| crypt::dxarckey::v2::init(data));
    value.put(py)
}
#[pyfunction]
pub fn crypt_aes_init_aes128(
    py: Python<'_>,
    round_key: &[u8],
    pwd: &[u8],
    pro_key: &[u8],
    crypt_version: u16,
) -> PyResult<Object> {
    let mut round_key = *fixed(round_key)?;
    crypt::aes::init_aes128(&mut round_key, fixed(pwd)?, fixed(pro_key)?, crypt_version);
    round_key.put(py)
}
#[pyfunction]
pub fn crypt_keystream_init_key(
    py: Python<'_>,
    key: &[u8],
    crypt_version: u16,
    pw: &[u8],
    pro_key: Option<&[u8]>,
    other: bool,
    key_string: &[u8],
) -> PyResult<Object> {
    let mut key = *fixed(key)?;
    crypt::keystream::init_key(
        &mut key,
        crypt_version,
        fixed(pw)?,
        pro_key.map(fixed).transpose()?,
        other,
        key_string,
    );
    key.put(py)
}
#[pyfunction]
pub fn crypt_datadecrypt_v3_5_is_protected(py: Python<'_>, data: &[u8]) -> PyResult<Object> {
    let value = crypt::datadecrypt::v3_5::is_protected(data);
    value.put(py)
}
#[pyfunction]
pub fn crypt_is_v35(py: Python<'_>, crypt_version: u16) -> PyResult<Object> {
    let value = crypt::is_v35(crypt_version);
    value.put(py)
}
#[pyfunction]
pub fn crypt_aes_key_expansion(py: Python<'_>, round_key: &[u8], key: &[u8]) -> PyResult<Object> {
    let mut round_key = *fixed(round_key)?;
    crypt::aes::key_expansion(&mut round_key, fixed(key)?);
    round_key.put(py)
}
#[pyfunction]
pub fn crypt_sha512_pro_v3_aes_size(py: Python<'_>, header_byte_12: u8, total_len: usize) -> PyResult<Object> {
    let value = crypt::sha512::pro_v3_aes_size(header_byte_12, total_len);
    value.put(py)
}
#[pyfunction]
pub fn pro_protection_key(py: Python<'_>, game_dat: &[u8]) -> PyResult<Object> {
    let mut game_dat = game_dat.to_vec();
    let value = py.detach(|| pro::protection_key(&mut game_dat)).checked()?;
    (game_dat.put(py)?, value.0.put(py)?, value.1.put(py)?).into_py_any(py)
}
#[pyfunction]
pub fn crypt_datadecrypt_v3_3_rng_decrypt(py: Python<'_>, data: &[u8], seed: u32) -> PyResult<Object> {
    let mut data = data.to_vec();
    py.detach(|| crypt::datadecrypt::v3_3::rng_decrypt(&mut data, seed));
    data.put(py)
}
#[pyfunction]
pub fn crypt_aes_round_key(py: Python<'_>) -> PyResult<Object> {
    let value = crypt::aes::round_key();
    value.put(py)
}
#[pyfunction]
pub fn crypt_customrng_run_chain(py: Python<'_>, rd: PyRefMut<'_, RngData>, seed1: u32, seed2: u32) -> PyResult<()> {
    with_rng(py, rd, |state| crypt::customrng::run_chain(state, seed1, seed2))
}
#[pyfunction]
pub fn crypt_keystream_special_key(py: Python<'_>) -> PyResult<Object> {
    let value = crypt::keystream::special_key();
    value.put(py)
}
#[pyfunction]
pub fn dxa_header_split_path(py: Python<'_>, path: &[u8], code_page: u32) -> PyResult<Object> {
    let value = py.detach(|| dxa::header::split_path(path, code_page));
    value.into_py_any(py)
}
#[pyfunction]
pub fn wolfx_static_blob(py: Python<'_>, key: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| wolfx::static_blob(key));
    value.put(py)
}
#[pyfunction]
pub fn dxa_header_uppercase_name(py: Python<'_>, name: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| dxa::header::uppercase_name(name));
    value.put(py)
}
#[pyfunction]
pub fn pro_unprotect_v1_dat(py: Python<'_>, data: &[u8], kind: &Arg<'_>) -> PyResult<Object> {
    let mut data = data.to_vec();
    let kind = pro::unprotect::Kind::get(kind)?;
    let value = py.detach(|| pro::unprotect::v1_dat(&mut data, kind)).checked()?;
    (data.put(py)?, value.0.put(py)?, value.1.put(py)?).into_py_any(py)
}
#[pyfunction]
pub fn pro_unprotect_v1_project(py: Python<'_>, data: &[u8], seed: u32) -> PyResult<Object> {
    let mut data = data.to_vec();
    py.detach(|| pro::unprotect::v1_project(&mut data, seed));
    data.put(py)
}
#[pyfunction]
pub fn pro_unprotect_v35_dat(py: Python<'_>, data: &[u8], kind: &Arg<'_>) -> PyResult<Object> {
    let mut data = data.to_vec();
    let kind = crypt::datadecrypt::v3_5::FileKind::get(kind)?;
    let value = py.detach(|| pro::unprotect::v35_dat(&mut data, kind)).checked()?;
    (data.put(py)?, value.put(py)?).into_py_any(py)
}
#[pyfunction]
pub fn pro_unprotect_v35_project(py: Python<'_>, data: &[u8]) -> PyResult<Object> {
    let mut data = data.to_vec();
    py.detach(|| pro::unprotect::v35_project(&mut data));
    data.put(py)
}
#[pyfunction]
pub fn wolfx_validate_checksum(py: Python<'_>, payload: &[u8], checksum: &[u8]) -> PyResult<Object> {
    let value = wolfx::validate_checksum(payload, fixed(checksum)?);
    value.put(py)
}
#[pyfunction]
pub fn crypt_protkey_validate_key(py: Python<'_>, key: &[u8], blob: &[u8]) -> PyResult<Object> {
    let value = crypt::protkey::validate_key(key, fixed(blob)?);
    value.put(py)
}
#[pyfunction]
pub fn pro_validate_protection_key(py: Python<'_>, key: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| pro::validate_protection_key(key));
    value.put(py)
}
#[pyfunction]
pub fn crypt_datadecrypt_v3_5_xor_pass(py: Python<'_>, data: &[u8], seed_indices: [usize; 3]) -> PyResult<Object> {
    let mut data = data.to_vec();
    py.detach(|| crypt::datadecrypt::v3_5::xor_pass(&mut data, seed_indices));
    data.put(py)
}
