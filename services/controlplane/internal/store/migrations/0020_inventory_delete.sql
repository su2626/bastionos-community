-- Assets and accounts no connection and no access policy refers to can be
-- deleted (docs/features/INVENTORY.md): a mistyped asset is removed rather
-- than kept disabled forever. Those with a history are only disabled, so
-- the connections and the audit trail keep pointing at them.
GRANT DELETE ON assets, accounts TO bastionos_app;
