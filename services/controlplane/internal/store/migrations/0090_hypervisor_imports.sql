-- 0090: assets imported from a hypervisor by the Community import
-- (ADR-0121).
--
-- An administrator reads a Proxmox VE cluster or VMware vSphere once and
-- imports the machines selected. Each asset is linked, like those of
-- Infrastructure Discovery (0066, ADR-0078), to the machine's key: the
-- "module" is the kind of hypervisor, `proxmox` or `vmware`, and importing
-- the machine again updates its asset instead of creating a second one.
-- Nothing else is stored: no hypervisor, no credential.

ALTER TABLE module_assets DROP CONSTRAINT module_assets_module_check;
ALTER TABLE module_assets ADD CONSTRAINT module_assets_module_check
  CHECK (module IN ('infrastructure-discovery', 'proxmox', 'vmware'));
