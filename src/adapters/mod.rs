pub mod node;
pub mod python;
pub mod rust;
pub mod system;

use crate::model::Ecosystem;
use std::path::Path;

pub trait EcosystemAdapter {
    fn ecosystem(&self) -> Ecosystem;
    fn detect(&self, project_dir: &Path) -> bool;
}
