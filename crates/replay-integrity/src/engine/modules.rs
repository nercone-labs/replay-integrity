use std::ffi::OsStr;

use crate::{Component, Conflicts, Engine, Journal, Module, ReplayError, RootManager};

impl Engine {
    /// Installs a module zip of `component` with the root manager. The module takes effect at
    /// the next boot.
    pub fn install_module(&mut self, component: Component, zip: &OsStr) -> Result<String, ReplayError> {
        let manager = RootManager::single(&self.layout)?;
        Journal::before_module(&self.store, &self.layout, component.module_id())?;
        self.log.info(format!("installing {} with {manager:?}", component.module_name()));
        manager.install_module(&self.layout, zip)
    }

    /// Disables the active conflicting modules (`Conflicts::disable`); they stop running at the
    /// next boot. Returns them as they are afterwards.
    pub fn disable_conflicts(&mut self) -> Result<Vec<Module>, ReplayError> {
        let disabled = Conflicts::disable(&self.layout)?;
        for module in &disabled {
            self.log.info(format!("disabled the conflicting module {} from the next boot", module.id));
        }
        Ok(disabled)
    }
}
