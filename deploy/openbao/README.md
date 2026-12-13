# OpenBao policies

`policies/<component>.hcl` are the policies for the **default mounts**
(`bastionos-kv`, `bastionos-transit`, and the optional `bastionos-pki`
and `bastionos-ssh`). They are generated, never edited by
hand:

```sh
for c in controlplane ssh-gateway db-gateway; do
  go run ./services/controlplane/cmd/controlplane openbao policy --component $c > deploy/openbao/policies/$c.hcl
done
```

For other mounts, render them with `BASTION_OPENBAO_KV_MOUNT` and
`BASTION_OPENBAO_TRANSIT_MOUNT` set. Setup guide:
[docs/integrations/OPENBAO.md](../../docs/integrations/OPENBAO.md).
