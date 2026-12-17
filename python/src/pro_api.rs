//! Wolf Pro keys and unprotection, and `.wolfx` decryption.

use super::*;

#[pyfunction]
pub fn pro_dxarc_key(py: Python<'_>, carrier: &[u8]) -> PyResult<Object> {
    let mut carrier = carrier.to_vec();
    let value = py.detach(|| pro::dxarc_key(&mut carrier)).checked()?;
    (carrier.put(py)?, value.put(py)?).into_py_any(py)
}

#[pyfunction]
pub fn pro_protection_key(py: Python<'_>, game_dat: &[u8]) -> PyResult<Object> {
    let mut game_dat = game_dat.to_vec();
    let value = py.detach(|| pro::protection_key(&mut game_dat)).checked()?;
    (game_dat.put(py)?, value.0.put(py)?, value.1.put(py)?).into_py_any(py)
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
pub fn pro_unprotect_v35_dat(py: Python<'_>, data: &[u8], file_type: &Arg<'_>) -> PyResult<Object> {
    let mut data = data.to_vec();
    let kind = rpg::coder::FileType::get(file_type)?.pro_v3_kind();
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
pub fn pro_unprotect_game_dat_update_size(py: Python<'_>, data: &[u8], old_size: u32) -> PyResult<Object> {
    let mut data = data.to_vec();
    py.detach(|| pro::unprotect::game_dat_update_size(&mut data, old_size))
        .checked()?;
    data.put(py)
}

#[pyfunction]
pub fn pro_validate_protection_key(py: Python<'_>, key: &[u8]) -> PyResult<Object> {
    let value = py.detach(|| pro::validate_protection_key(key));
    value.put(py)
}

#[pyfunction]
pub fn wolfx_decrypt(py: Python<'_>, enc: &[u8], key: &[u8], magic_str: &[u8], magic_int: u32) -> PyResult<Object> {
    let value = py.detach(|| wolfx::decrypt(enc, key, magic_str, magic_int)).checked()?;
    value.put(py)
}
