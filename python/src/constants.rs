//! Export format signatures and version constants.
//!
//! ```python
//! from fenriir.rpg.map import MAGIC
//! print(MAGIC)
//! ```

use super::*;
#[pyfunction]
pub fn rpg_game_dat_magic(py: Python<'_>) -> PyResult<Object> {
    Ok(class!(py, Magic)
        .call1((rpg::game_dat::MAGIC.bytes, rpg::game_dat::MAGIC.utf8_index))?
        .unbind())
}
#[pyfunction]
pub fn rpg_map_magic(py: Python<'_>) -> PyResult<Object> {
    Ok(class!(py, Magic)
        .call1((rpg::map::MAGIC.bytes, rpg::map::MAGIC.utf8_index))?
        .unbind())
}
#[pyfunction]
pub fn rpg_common_events_magic(py: Python<'_>) -> PyResult<Object> {
    Ok(class!(py, Magic)
        .call1((rpg::common_events::MAGIC.bytes, rpg::common_events::MAGIC.utf8_index))?
        .unbind())
}
#[pyfunction]
pub fn rpg_database_magic(py: Python<'_>) -> PyResult<Object> {
    Ok(class!(py, Magic)
        .call1((rpg::database::MAGIC.bytes, rpg::database::MAGIC.utf8_index))?
        .unbind())
}
