-- 0034: the gateway replica that holds a connection (ADR-0038).
--
-- Replicas of a gateway may share one mTLS identity (connections.gateway):
-- each also names itself (gateway_instance) and says where other replicas
-- reach it (gateway_peer, an https:// URL), so that a live view reaching
-- another replica is relayed to the one that holds the connection. Routing
-- data from an authenticated gateway, not credentials.

ALTER TABLE connections
  ADD COLUMN gateway_instance text CHECK (gateway_instance IS NULL OR (length(gateway_instance) BETWEEN 1 AND 255 AND gateway_instance !~ '[[:cntrl:]]')),
  ADD COLUMN gateway_peer text CHECK (gateway_peer IS NULL OR (length(gateway_peer) BETWEEN 9 AND 2048 AND gateway_peer ~ '^https://' AND gateway_peer !~ '[[:cntrl:][:space:]]'));

GRANT INSERT (gateway_instance, gateway_peer) ON connections TO bastionos_app;
