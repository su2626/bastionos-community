-- 0076: fallback servers of a directory (LDAP high availability).
--
-- * fallback_urls: up to four more servers of the same directory, tried in
--   order when the server of `url` cannot be reached or its TLS handshake
--   fails. Every one is in the same TLS mode as `url` (ldaps://, or ldap://
--   with StartTLS), trusts the same CA bundle and binds with the same bind
--   account. Empty: `url` alone, as before.

CREATE FUNCTION bastionos_directory_fallbacks_ok(urls text[], start_tls boolean)
RETURNS boolean
LANGUAGE sql IMMUTABLE
AS $$
  SELECT coalesce(bool_and(length(u) <= 520
                           AND u ~ '^ldaps?://[^[:space:][:cntrl:]/?#]+$'
                           AND (u LIKE 'ldaps://%') = NOT start_tls), true)
  FROM unnest(urls) AS u
$$;

ALTER TABLE directories
  ADD COLUMN fallback_urls text[] NOT NULL DEFAULT '{}',
  ADD CONSTRAINT directories_fallback_urls CHECK (
    cardinality(fallback_urls) <= 4
    AND array_position(fallback_urls, NULL) IS NULL
    AND bastionos_directory_fallbacks_ok(fallback_urls, start_tls)
  );

GRANT INSERT (fallback_urls), UPDATE (fallback_urls) ON directories TO bastionos_app;
