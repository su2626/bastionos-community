// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package dbcore

import "testing"

func TestRedactStatement(t *testing.T) {
	pg := []struct{ in, want string }{
		{"SELECT 1", "SELECT 1"},
		{"ALTER ROLE app PASSWORD 's3cret'", "ALTER ROLE app PASSWORD '***'"},
		{"alter user app with encrypted password 'it''s' valid until 'infinity'", "alter user app with encrypted password '***' valid until 'infinity'"},
		{"CREATE ROLE r LOGIN PASSWORD E'a\\'b' ", "CREATE ROLE r LOGIN PASSWORD '***' "},
		{"ALTER ROLE r PASSWORD $$x'y$$; SELECT 2", "ALTER ROLE r PASSWORD '***'; SELECT 2"},
		{"ALTER ROLE r PASSWORD $p$x$$y$p$", "ALTER ROLE r PASSWORD '***'"},
		{"ALTER ROLE r PASSWORD 'cut here", "ALTER ROLE r PASSWORD '***'"},
		{"ALTER ROLE r PASSWORD NULL", "ALTER ROLE r PASSWORD NULL"},
		{"CREATE USER MAPPING FOR app SERVER s OPTIONS (user 'u', password 'p')", "CREATE USER MAPPING FOR app SERVER s OPTIONS (user 'u', password '***')"},
		{"SELECT dblink_connect('host=db user=u password=secret dbname=x')", "SELECT dblink_connect('host=db user=u password=*** dbname=x')"},
		{"SELECT dblink_connect('host=db password=''two words''')", "SELECT dblink_connect('host=db password=***')"},
		{"SELECT dblink_connect('postgresql://u:secret@db/x')", "SELECT dblink_connect('postgresql://u:***@db/x')"},
		{"SET password_encryption = 'scram-sha-256'", "SET password_encryption = 'scram-sha-256'"},
		{"SELECT * FROM users WHERE password = $1", "SELECT * FROM users WHERE password = $1"},
		// A backslash ends nothing in PostgreSQL's '...': the next password
		// is redacted too.
		{"ALTER ROLE a PASSWORD 'endswith\\'; ALTER ROLE b PASSWORD 'topsecret';", "ALTER ROLE a PASSWORD '***'; ALTER ROLE b PASSWORD '***';"},
		{"ALTER ROLE r PASSWORD 'a\\' VALID UNTIL 'x'", "ALTER ROLE r PASSWORD '***' VALID UNTIL 'x'"},
	}
	my := []struct{ in, want string }{
		{"CREATE USER 'app'@'%' IDENTIFIED BY 's3cret'", "CREATE USER 'app'@'%' IDENTIFIED BY '***'"},
		{"alter user app identified with caching_sha2_password by \"it\\\"s\" ;", "alter user app identified with caching_sha2_password by '***' ;"},
		{"ALTER USER app IDENTIFIED BY 'it\\'s' PASSWORD EXPIRE NEVER", "ALTER USER app IDENTIFIED BY '***' PASSWORD EXPIRE NEVER"},
		{"CREATE USER app IDENTIFIED BY PASSWORD '*94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29'", "CREATE USER app IDENTIFIED BY PASSWORD '***'"},
		{"CREATE USER app IDENTIFIED VIA ed25519 USING PASSWORD('pw')", "CREATE USER app IDENTIFIED VIA ed25519 USING PASSWORD('***')"},
		{"SET PASSWORD = 'pw'", "SET PASSWORD = '***'"},
		{"SET PASSWORD = PASSWORD('it''s')", "SET PASSWORD = PASSWORD('***')"},
		{"set password=password(\"pw\")", "set password=password('***')"},
		{"SET PASSWORD FOR 'app'@'%' = PASSWORD('pw')", "SET PASSWORD FOR 'app'@'%' = PASSWORD('***')"},
		{"CHANGE REPLICATION SOURCE TO SOURCE_HOST='db', SOURCE_PASSWORD='pw'", "CHANGE REPLICATION SOURCE TO SOURCE_HOST='db', SOURCE_PASSWORD='***'"},
		{"CHANGE MASTER TO MASTER_PASSWORD = 'pw', MASTER_PORT=3306", "CHANGE MASTER TO MASTER_PASSWORD = '***', MASTER_PORT=3306"},
		{"SELECT password_hash FROM accounts", "SELECT password_hash FROM accounts"},
		// In MySQL a backslash escapes the quote: the literal goes on.
		{"ALTER USER a IDENTIFIED BY 'x\\'y'; ALTER USER b IDENTIFIED BY 'z';", "ALTER USER a IDENTIFIED BY '***'; ALTER USER b IDENTIFIED BY '***';"},
		{"ALTER USER a IDENTIFIED /* c */ BY -- d\n 'x'", "ALTER USER a IDENTIFIED /* c */ BY -- d\n '***'"},
		// $...$ and E'...' are PostgreSQL's only.
		{"SELECT 'x' AS password, $$a$$", "SELECT 'x' AS password, $$a$$"},
		{"SELECT dblink_connect('postgresql://u:secret@db/x')", "SELECT dblink_connect('postgresql://u:***@db/x')"},
	}
	ms := []struct{ in, want string }{
		{"CREATE LOGIN app WITH PASSWORD = N'it''s', CHECK_POLICY = OFF", "CREATE LOGIN app WITH PASSWORD = '***', CHECK_POLICY = OFF"},
		{"ALTER LOGIN app WITH PASSWORD = 'new' OLD_PASSWORD = 'old'", "ALTER LOGIN app WITH PASSWORD = '***' OLD_PASSWORD = '***'"},
		{"CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'mk'", "CREATE MASTER KEY ENCRYPTION BY PASSWORD = '***'"},
		{"CREATE CREDENTIAL c WITH IDENTITY = 'u', SECRET = N'k'", "CREATE CREDENTIAL c WITH IDENTITY = 'u', SECRET = '***'"},
		// A backslash escapes nothing in T-SQL.
		{"ALTER LOGIN a WITH PASSWORD = 'x\\'; ALTER LOGIN b WITH PASSWORD = 'y'", "ALTER LOGIN a WITH PASSWORD = '***'; ALTER LOGIN b WITH PASSWORD = '***'"},
		{"SELECT name FROM sys.sql_logins WHERE password_hash IS NULL", "SELECT name FROM sys.sql_logins WHERE password_hash IS NULL"},
	}
	for _, set := range []struct {
		d     Dialect
		cases []struct{ in, want string }
	}{{PostgreSQL, pg}, {MySQL, my}, {SQLServer, ms}} {
		for _, c := range set.cases {
			got, redacted := RedactStatement(c.in, set.d)
			if got != c.want || redacted != (c.in != c.want) {
				t.Errorf("RedactStatement(%q, %d) = %q, %v; want %q", c.in, set.d, got, redacted, c.want)
			}
		}
	}
}
