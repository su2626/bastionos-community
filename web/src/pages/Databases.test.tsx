// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  gatewayHost,
  kubeconfig,
  mongoshCommand,
  mongoURI,
  mysqlCommand,
  psqlCommand,
  redisCommand,
  sqlcmdCommand,
  sqlServerConnectionString,
  type DatabaseToken,
} from '../lib/databases';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const targets = {
  truncated: false,
  ssh_gateway: { port: 2222 },
  nodes: [],
  assets: [
    {
      id: 'a-db',
      name: 'pg-prod',
      address: 'pg-prod.lan',
      platform: 'postgresql',
      tags: [],
      ssh_port: 5432,
      accounts: [
        { id: 'c-app', username: 'app', credential_type: 'password', protocols: ['postgresql'], actions: ['connect'], privileged: false },
        { id: 'c-ro', username: 'reader', credential_type: 'password', protocols: ['postgresql'], actions: ['download'], privileged: false },
      ],
    },
  ],
};
const mysqlTargets = {
  truncated: false,
  ssh_gateway: { port: 2222 },
  nodes: [],
  assets: [
    {
      id: 'a-maria',
      name: 'boutique',
      address: 'maria.lan',
      platform: 'mariadb',
      tags: [],
      ssh_port: 3306,
      accounts: [{ id: 'c-shop', username: 'shop', credential_type: 'password', protocols: ['mysql'], actions: ['connect'], privileged: false }],
    },
  ],
};
const redisTargets = {
  truncated: false,
  ssh_gateway: { port: 2222 },
  nodes: [],
  assets: [
    {
      id: 'a-cache',
      name: 'cache',
      address: 'cache.lan',
      platform: 'redis',
      tags: [],
      ssh_port: 6379,
      accounts: [{ id: 'c-def', username: 'default', credential_type: 'password', protocols: ['redis'], actions: ['connect'], privileged: false }],
    },
  ],
};
const mongoTargets = {
  truncated: false,
  ssh_gateway: { port: 2222 },
  nodes: [],
  assets: [
    {
      id: 'a-docs',
      name: 'docs',
      address: 'docs.lan',
      platform: 'mongodb',
      tags: [],
      ssh_port: 27017,
      accounts: [{ id: 'c-rep', username: 'reporting', credential_type: 'password', protocols: ['mongodb'], actions: ['connect'], privileged: false }],
    },
  ],
};
const sqlTargets = {
  truncated: false,
  ssh_gateway: { port: 2222 },
  nodes: [],
  assets: [
    {
      id: 'a-erp',
      name: 'erp',
      address: 'erp.lan',
      platform: 'sqlserver',
      tags: [],
      ssh_port: 1433,
      accounts: [{ id: 'c-fin', username: 'finance', credential_type: 'password', protocols: ['sqlserver'], actions: ['connect'], privileged: false }],
    },
  ],
};
const kubeTargets = {
  truncated: false,
  ssh_gateway: { port: 2222 },
  nodes: [],
  assets: [
    {
      id: 'a-k8s',
      name: 'k8s-prod',
      address: '10.0.0.11',
      platform: 'kubernetes',
      tags: [],
      ssh_port: 6443,
      accounts: [{ id: 'c-dep', username: 'deployer', credential_type: 'token', protocols: ['kubernetes'], actions: ['connect'], privileged: false }],
    },
  ],
};
const oracleTargets = {
  truncated: false,
  ssh_gateway: { port: 2222 },
  nodes: [],
  assets: [
    {
      id: 'a-ora',
      name: 'ora-01',
      address: '10.0.0.12',
      platform: 'oracle',
      tags: [],
      ssh_port: 1521,
      accounts: [{ id: 'c-hr', username: 'hr', credential_type: 'password', protocols: ['oracle'], actions: ['connect'], privileged: false }],
    },
  ],
};
const token = (over: Partial<DatabaseToken> = {}): DatabaseToken => ({
  id: 't-1',
  account_id: 'c-app',
  asset_name: 'pg-prod',
  account_username: 'app',
  protocol: 'postgresql',
  port: 5432,
  user_name: 'alice#app@pg-prod',
  gateway: { port: 15432 },
  created_at: '2026-11-18T20:00:00Z',
  expires_at: '2026-11-19T04:00:00Z',
  ...over,
});

function server(list: DatabaseToken[] = [], issued: DatabaseToken = token({ token: 'bdt_secret-shown-once' })) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
    on('GET', `${base}/my-targets?protocol=postgresql`, () => ({ status: 200, body: targets })),
    on('GET', `${base}/my-targets?protocol=mysql`, () => ({ status: 200, body: mysqlTargets })),
    on('GET', `${base}/my-targets?protocol=redis`, () => ({ status: 200, body: redisTargets })),
    on('GET', `${base}/my-targets?protocol=mongodb`, () => ({ status: 200, body: mongoTargets })),
    on('GET', `${base}/my-targets?protocol=sqlserver`, () => ({ status: 200, body: sqlTargets })),
    on('GET', `${base}/my-targets?protocol=oracle`, () => ({ status: 200, body: oracleTargets })),
    on('GET', `${base}/my-targets?protocol=kubernetes`, () => ({ status: 200, body: kubeTargets })),
    on('GET', `${base}/database-tokens`, () => ({ status: 200, body: { items: list } })),
    on('POST', `${base}/database-tokens`, () => ({ status: 201, body: issued })),
    on('DELETE', `${base}/database-tokens/t-1`, () => ({ status: 204 })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
  vi.restoreAllMocks();
});

describe('Databases', () => {
  it('issues a token for an account that allows connections and shows how to connect once', async () => {
    const calls = server();
    renderApp('/databases');
    const issue = await screen.findByRole('button', { name: 'obtenir un jeton pour app sur pg-prod' });
    // A SQL database also opens in the workbench, in a tab of the terminal space.
    const wb = screen.getByRole('link', { name: 'Ouvrir l’atelier SQL de app sur pg-prod' });
    expect(wb).toHaveAttribute('href', '/terminal?asset=pg-prod&account=app&mode=sql');
    expect(wb).toHaveAttribute('target', '_blank');
    // An account without connect offers no token.
    expect(screen.queryByText('reader')).toBeNull();
    await userEvent.selectOptions(screen.getByRole('combobox'), '60');
    await userEvent.click(issue);
    expect(await screen.findByLabelText('mot de passe (jeton)')).toHaveTextContent('bdt_secret-shown-once');
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ asset: 'pg-prod', account: 'app', ttl_minutes: 60 });
    expect(screen.getByText('alice#app@pg-prod')).toBeInTheDocument();
    expect(screen.getByText('15432')).toBeInTheDocument();
    expect(screen.getByText("psql 'host=localhost port=15432 user=alice#app@pg-prod dbname=postgres sslmode=require'")).toBeInTheDocument();
    // The secret is gone once the user says it is copied.
    await userEvent.click(screen.getByRole('button', { name: 'J’ai copié le jeton' }));
    expect(screen.queryByText('bdt_secret-shown-once')).toBeNull();
  });

  it('lists MySQL and MariaDB accounts with PostgreSQL ones and shows the mysql command', async () => {
    const calls = server(
      [],
      token({ token: 'bdt_mysql', account_username: 'shop', asset_name: 'boutique', protocol: 'mysql', port: 3306, user_name: 'alice#shop@boutique', gateway: { port: 13306 } }),
    );
    renderApp('/databases');
    const issue = await screen.findByRole('button', { name: 'obtenir un jeton pour shop sur boutique' });
    expect(screen.getByText('MySQL / MariaDB')).toBeInTheDocument();
    expect(screen.getByText('PostgreSQL')).toBeInTheDocument();
    await userEvent.click(issue);
    expect(await screen.findByLabelText('mot de passe (jeton)')).toHaveTextContent('bdt_mysql');
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ asset: 'boutique', account: 'shop', ttl_minutes: 480 });
    expect(screen.getByText('13306')).toBeInTheDocument();
    expect(screen.getByText("mysql --host=localhost --port=13306 --user='alice#shop@boutique' --ssl-mode=REQUIRED --password")).toBeInTheDocument();
    await userEvent.type(screen.getByRole('textbox', { name: 'base' }), 'shop');
    expect(screen.getByText("mysql --host=localhost --port=13306 --user='alice#shop@boutique' --ssl-mode=REQUIRED --password shop")).toBeInTheDocument();
    expect(screen.getByText(/remplacez --ssl-mode=REQUIRED par --ssl/)).toBeInTheDocument();
  });

  it('lists Redis and Valkey accounts and shows the redis-cli command', async () => {
    server(
      [],
      token({ token: 'bdt_redis', account_username: 'default', asset_name: 'cache', protocol: 'redis', port: 6379, user_name: 'alice#default@cache', gateway: { port: 16379 } }),
    );
    renderApp('/databases');
    const issue = await screen.findByRole('button', { name: 'obtenir un jeton pour default sur cache' });
    expect(screen.getByText('Redis / Valkey')).toBeInTheDocument();
    // Redis does not open in the SQL workbench.
    expect(screen.queryByRole('link', { name: 'Ouvrir l’atelier SQL de default sur cache' })).toBeNull();
    await userEvent.click(issue);
    expect(await screen.findByLabelText('mot de passe (jeton)')).toHaveTextContent('bdt_redis');
    expect(screen.getByText('16379')).toBeInTheDocument();
    expect(screen.getByText("redis-cli --tls -h localhost -p 16379 --user 'alice#default@cache' --askpass")).toBeInTheDocument();
    await userEvent.type(screen.getByRole('textbox', { name: 'numéro de base' }), '2');
    expect(screen.getByText("redis-cli --tls -h localhost -p 16379 --user 'alice#default@cache' --askpass -n 2")).toBeInTheDocument();
    expect(screen.getByText(/--askpass/, { selector: 'p' })).toBeInTheDocument();
  });

  it('lists MongoDB accounts and shows the mongosh command and the connection string', async () => {
    server(
      [],
      token({ token: 'bdt_mongo', account_username: 'reporting', asset_name: 'docs', protocol: 'mongodb', port: 27017, user_name: 'alice#reporting@docs', gateway: { port: 17017 } }),
    );
    renderApp('/databases');
    const issue = await screen.findByRole('button', { name: 'obtenir un jeton pour reporting sur docs' });
    expect(screen.getByText('MongoDB')).toBeInTheDocument();
    await userEvent.click(issue);
    expect(await screen.findByLabelText('mot de passe (jeton)')).toHaveTextContent('bdt_mongo');
    expect(screen.getByText('17017')).toBeInTheDocument();
    const cmd = "mongosh --tls --host localhost --port 17017 --authenticationMechanism PLAIN --authenticationDatabase '$external' --username 'alice#reporting@docs'";
    expect(screen.getByText(cmd)).toBeInTheDocument();
    expect(screen.getByText('mongodb://alice%23reporting%40docs@localhost:17017/?tls=true&authMechanism=PLAIN&authSource=%24external')).toBeInTheDocument();
    await userEvent.type(screen.getByRole('textbox', { name: 'base' }), 'shop');
    expect(screen.getByText(`${cmd} shop`)).toBeInTheDocument();
    expect(screen.getByText(/serveur autonome/, { selector: 'p' })).toBeInTheDocument();
  });

  it('lists Kubernetes accounts and offers a kubeconfig with the token', async () => {
    const kube = token({
      token: 'bdt_kube',
      account_username: 'deployer',
      asset_name: 'k8s-prod',
      protocol: 'kubernetes',
      port: 6443,
      user_name: 'alice#deployer@k8s-prod',
      gateway: { port: 16443 },
    });
    server([], kube);
    const created: Blob[] = [];
    URL.createObjectURL = vi.fn((b: Blob) => {
      created.push(b);
      return 'blob:kubeconfig';
    });
    URL.revokeObjectURL = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    renderApp('/databases');
    const issue = await screen.findByRole('button', { name: 'obtenir un jeton pour deployer sur k8s-prod' });
    expect(screen.getByText('Kubernetes')).toBeInTheDocument();
    await userEvent.click(issue);
    await userEvent.click(await screen.findByRole('button', { name: 'Télécharger le kubeconfig' }));
    expect(click).toHaveBeenCalled();
    expect(await created[0]?.text()).toBe(kubeconfig(kube, 'localhost'));
    expect(screen.getByText("kubectl --kubeconfig kubeconfig-k8s-prod.yaml get pods")).toBeInTheDocument();
    expect(screen.getByText(/port-forward/, { selector: 'p' })).toBeInTheDocument();
    // No password row: the token is in the kubeconfig only.
    expect(screen.queryByLabelText('mot de passe (jeton)')).toBeNull();
  });

  it('lists SQL Server accounts and shows the sqlcmd command and the connection string', async () => {
    server(
      [],
      token({ token: 'bdt_mssql', account_username: 'finance', asset_name: 'erp', protocol: 'sqlserver', port: 1433, user_name: 'alice#finance@erp', gateway: { port: 11433 } }),
    );
    renderApp('/databases');
    const issue = await screen.findByRole('button', { name: 'obtenir un jeton pour finance sur erp' });
    expect(screen.getByText('SQL Server')).toBeInTheDocument();
    await userEvent.click(issue);
    expect(await screen.findByLabelText('mot de passe (jeton)')).toHaveTextContent('bdt_mssql');
    expect(screen.getByText("sqlcmd -S 'tcp:localhost,11433' -U 'alice#finance@erp'")).toBeInTheDocument();
    expect(screen.getByText('Server=tcp:localhost,11433;User ID=alice#finance@erp;Encrypt=True')).toBeInTheDocument();
    await userEvent.type(screen.getByRole('textbox', { name: 'base' }), 'ledger');
    expect(screen.getByText("sqlcmd -S 'tcp:localhost,11433' -U 'alice#finance@erp' -d ledger")).toBeInTheDocument();
    expect(screen.getByText('Server=tcp:localhost,11433;Database=ledger;User ID=alice#finance@erp;Encrypt=True')).toBeInTheDocument();
    expect(screen.getByText(/SQLCMDPASSWORD/, { selector: 'p' })).toBeInTheDocument();
  });

  it('asks the Oracle service name, then shows the EZConnect and JDBC addresses', async () => {
    const route = 'bastion_abcdefghijklmnopqrstuvwxyz234567abcdefghij';
    const calls = server(
      [],
      token({
        token: 'bdt_oracle', account_username: 'hr', asset_name: 'ora-01', protocol: 'oracle', port: 1521, user_name: 'alice#hr@ora-01',
        gateway: { port: 12484 }, oracle: { service_name: route, database_service: 'FREEPDB1' },
      }),
    );
    renderApp('/databases');
    const open = await screen.findByRole('link', { name: 'Ouvrir l’atelier SQL de hr sur ora-01' });
    expect(open).toHaveAttribute('href', '/terminal?asset=ora-01&account=hr&mode=sql');
    expect(screen.getByText('Oracle Database')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'obtenir un jeton pour hr sur ora-01' }));
    // Nothing is issued before the service name is given.
    const form = screen.getByRole('form', { name: 'Jeton Oracle pour hr sur ora-01' });
    const submit = within(form).getByRole('button', { name: 'Obtenir un jeton' });
    expect(submit).toBeDisabled();
    expect(calls.some((c) => c.method === 'POST')).toBe(false);
    await userEvent.type(within(form).getByRole('textbox', { name: 'nom de service de la base' }), 'FREEPDB1');
    await userEvent.click(submit);
    expect(await screen.findByLabelText('mot de passe (jeton)')).toHaveTextContent('bdt_oracle');
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ asset: 'ora-01', account: 'hr', ttl_minutes: 480, oracle_service: 'FREEPDB1' });
    expect(screen.queryByRole('form', { name: 'Jeton Oracle pour hr sur ora-01' })).toBeNull();
    expect(screen.getByText(route)).toBeInTheDocument();
    expect(screen.getByText(`tcps://localhost:12484/${route}`)).toBeInTheDocument();
    expect(screen.getByText(`jdbc:oracle:thin:@tcps://localhost:12484/${route}`)).toBeInTheDocument();
    expect(screen.getByText(/sqlplus/, { selector: 'p' })).toBeInTheDocument();
  });

  it('lists the tokens and revokes one after a confirmation', async () => {
    const calls = server([token({ last_used_at: '2026-11-18T21:00:00Z' }), token({ id: 't-2', revoked_at: '2026-11-18T21:30:00Z' })]);
    renderApp('/databases');
    const table = (await screen.findByRole('button', { name: 'révoquer' })).closest('table') as HTMLElement;
    expect(within(table).getByText('révoqué')).toBeInTheDocument();
    const revoke = within(table).getByRole('button', { name: 'révoquer' });
    await userEvent.click(revoke);
    expect(calls.some((c) => c.method === 'DELETE')).toBe(false);
    await userEvent.click(within(table).getByRole('button', { name: 'confirmer la révocation' }));
    await waitFor(() => { expect(calls.some((c) => c.method === 'DELETE' && c.path === `${base}/database-tokens/t-1`)).toBe(true); });
  });

  it('says why a token is refused', async () => {
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
      on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
      on('GET', `${base}/my-targets?protocol=postgresql`, () => ({ status: 200, body: targets })),
      on('GET', `${base}/my-targets?protocol=mysql`, () => ({ status: 200, body: mysqlTargets })),
      on('GET', `${base}/my-targets?protocol=redis`, () => ({ status: 200, body: redisTargets })),
    on('GET', `${base}/my-targets?protocol=mongodb`, () => ({ status: 200, body: mongoTargets })),
    on('GET', `${base}/my-targets?protocol=sqlserver`, () => ({ status: 200, body: sqlTargets })),
    on('GET', `${base}/my-targets?protocol=oracle`, () => ({ status: 200, body: oracleTargets })),
    on('GET', `${base}/my-targets?protocol=kubernetes`, () => ({ status: 200, body: kubeTargets })),
      on('GET', `${base}/database-tokens`, () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/database-tokens`, () => ({ status: 403, body: { type: 'about:blank', title: 'Access denied', status: 403, code: 'ACCESS_DENIED' } })),
    ]);
    renderApp('/databases');
    await userEvent.click(await screen.findByRole('button', { name: 'obtenir un jeton pour app sur pg-prod' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Aucune règle d’accès ne vous autorise ce compte maintenant.');
  });
});

describe('sqlcmdCommand', () => {
  it('quotes for the shell and the connection string', () => {
    const t = token({ protocol: 'sqlserver', user_name: "o'brien#fin@erp 1", gateway: { port: 11433 } });
    expect(sqlcmdCommand(t, '::1', 'x; rm')).toBe(String.raw`sqlcmd -S 'tcp:[::1],11433' -U 'o'\''brien#fin@erp 1' -d 'x; rm'`);
    expect(sqlServerConnectionString(t, 'db.example.org', 'a;b')).toBe(`Server=tcp:db.example.org,11433;Database="a;b";User ID="o'brien#fin@erp 1";Encrypt=True`);
  });
});

describe('mongoshCommand', () => {
  it('quotes the user name and takes only a plain database name', () => {
    const t = token({ protocol: 'mongodb', user_name: "o'brien#rep@docs 1", gateway: { port: 17017 } });
    expect(mongoshCommand(t, 'db.example.org', 'shop')).toBe(
      String.raw`mongosh --tls --host db.example.org --port 17017 --authenticationMechanism PLAIN --authenticationDatabase '$external' --username 'o'\''brien#rep@docs 1' shop`,
    );
    expect(mongoshCommand(t, 'db.example.org', 'x; rm')).not.toMatch(/rm/);
    expect(mongoURI(t, '::1', 'x/y')).toBe("mongodb://o'brien%23rep%40docs%201@[::1]:17017/?tls=true&authMechanism=PLAIN&authSource=%24external");
  });
});

describe('redisCommand', () => {
  it('quotes the user name and takes only a database number', () => {
    const t = token({ protocol: 'redis', user_name: "o'brien#default@cache 1", gateway: { port: 16379 } });
    expect(redisCommand(t, 'db.example.org')).toBe(String.raw`redis-cli --tls -h db.example.org -p 16379 --user 'o'\''brien#default@cache 1' --askpass`);
    expect(redisCommand(t, 'db.example.org', '0')).not.toMatch(/-n/);
    expect(redisCommand(t, 'db.example.org', 'x; rm')).not.toMatch(/rm/);
  });
});

describe('Databases outside an organization', () => {
  it('says that an administrator who is not a member has no access of their own', async () => {
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
      on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
    ]);
    renderApp('/databases');
    expect(await screen.findByText(/aucun accès personnel/)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
  });
});

describe('psqlCommand', () => {
  it('quotes values that are not plain and prefers the configured gateway host', () => {
    const t = token({ user_name: "o'brien#app@pg prod", gateway: { host: 'db.example.org', port: 5433 } });
    expect(gatewayHost(t, 'console.example.org')).toBe('db.example.org');
    // The shell gives psql: host=db.example.org port=5433 user='o\'brien#app@pg prod' dbname='my db' sslmode=require
    expect(psqlCommand(t, gatewayHost(t), 'my db')).toBe(
      String.raw`psql 'host=db.example.org port=5433 user='\''o\'\''brien#app@pg prod'\'' dbname='\''my db'\'' sslmode=require'`,
    );
    expect(gatewayHost(token(), 'console.example.org')).toBe('console.example.org');
  });
});

describe('mysqlCommand', () => {
  it('quotes the user name and the database for the shell', () => {
    const t = token({ protocol: 'mysql', user_name: "o'brien#shop@maria db", gateway: { port: 13306 } });
    expect(mysqlCommand(t, 'db.example.org', 'my db')).toBe(
      String.raw`mysql --host=db.example.org --port=13306 --user='o'\''brien#shop@maria db' --ssl-mode=REQUIRED --password 'my db'`,
    );
    expect(mysqlCommand(t, 'db.example.org')).toMatch(/--password$/);
  });
});

describe('kubeconfig', () => {
  it('names the account in the server path, carries the gateway authority and the token', () => {
    const t = token({
      token: 'bdt_kube',
      asset_name: 'k8s prod',
      protocol: 'kubernetes',
      user_name: "o'brien#deployer@k8s prod",
      gateway: { port: 16443, ca_certificate: '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n' },
    });
    const cfg = kubeconfig(t, 'fd00::1');
    expect(cfg).toContain('    server: "https://[fd00::1]:16443/clusters/o\'brien%23deployer%40k8s%20prod"');
    expect(cfg).toContain(`    certificate-authority-data: ${btoa('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n')}`);
    expect(cfg).toContain('    token: "bdt_kube"');
    expect(cfg).toContain('current-context: "bastionos-k8s prod"');
    expect(kubeconfig(token({ protocol: 'kubernetes', token: 'bdt_x' }), 'gw.lan')).not.toContain('certificate-authority-data');
  });
});
