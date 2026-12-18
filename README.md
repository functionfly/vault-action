# functionfly/vault-action

A GitHub Actions composite action that fetches secrets from the
[FunctionFly vault][vault] and exports them as environment variables
in your workflow.

[vault]: https://github.com/functionfly/functionfly

**Published.** This action lives in its own public repository,
[`functionfly/vault-action`](https://github.com/functionfly/vault-action),
and the `v1` tag is what a workflow references. The copy in this
repository is the source of truth; the published repository is what a
reader installs.

## Quick start

```yaml
- uses: functionfly/vault-action@v1
  with:
    api-key: ${{ secrets.FUNCTIONFLY_API_KEY }}
    tenant-id: ${{ secrets.FUNCTIONFLY_TENANT_ID }}
    secrets: |
      STRIPE_API_KEY: 11111111-1111-1111-1111-111111111111
      DB_PASSWORD:    22222222-2222-2222-2222-222222222222
    export-vars: |
      STRIPE_API_KEY
      DB_PASSWORD
- name: Use them
  run: |
    echo "Stripe key prefix: ${STRIPE_API_KEY:0:8}"
```

## What it does

1. Fetches each `secret-uuid` from the FunctionFly vault using your
   API token. The request carries the `X-Tenant-ID` header, because the
   platform identifies the tenant that way — without it a tenant-scoped
   vault read is answered as if the caller had no tenant.
2. Exports the secret to the workflow's environment, keyed by the
   `ENV_VAR` you specified:
   - with `vault-passphrase` set, the payload is decrypted **in the
     step** and the **plaintext** is exported;
   - with no passphrase, the **encrypted payload** is exported verbatim
     for a downstream step to decrypt itself.
3. (Optional) Re-fetches every `refresh-interval` to keep long
   workflows' secrets fresh.

Both export paths use the same mechanism, so the refreshed values are
always in the same format as the initial ones.

Because the vault is zero-knowledge, without a passphrase the values
written to `$GITHUB_ENV` are the AES-256-GCM ciphertext + IV + salt +
auth tag. To **use** them, your job needs the passphrase used during
encryption — typically stored as a separate GitHub Actions secret
(`FUNCFLY_VAULT_PASSPHRASE`). The bundled
[`decrypt.mjs`](decrypt.mjs) helper does this; it reads the payload on
**stdin** (never as a command-line argument, which would expose it in
the runner's process table) and prints the plaintext without a trailing
newline.

```bash
export FUNCFLY_VAULT_PASSPHRASE="${{ secrets.FUNCFLY_VAULT_PASSPHRASE }}"
printf '%s' "$STRIPE_API_KEY" | node "$GITHUB_ACTION_PATH/decrypt.mjs"
```

## Refreshing during a long job

With `refresh-interval` set, the action performs one refresh cycle
immediately (so `refreshed-count` reflects a real cycle) and then
starts a **detached** background refresher that keeps re-fetching for
the rest of the job. The refresher writes to `$GITHUB_ENV`, which the
runner applies at the end of every step, so a rotated credential lands
in the following steps.

The refresher's PID is written to `$RUNNER_TEMP/ffly-vault-refresh.pid`
and its log to `$RUNNER_TEMP/ffly-vault-refresh.log`. Stop it at the
end of the job with:

```yaml
- name: Stop vault refresh
  if: always()
  shell: bash
  run: |
    pid_file="$RUNNER_TEMP/ffly-vault-refresh.pid"
    if [ -f "$pid_file" ]; then
      kill "$(cat "$pid_file")" 2>/dev/null || true
      rm -f "$pid_file"
    fi
```

The runner also tears the job's processes down when the job finishes.

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `api-key` | yes | — | FunctionFly API token |
| `api-url` | no | `https://api.functionfly.com` | API base URL |
| `tenant-id` | yes | — | Tenant UUID owning the secrets |
| `secrets` | yes | — | Newline-separated `ENV_VAR: secret-uuid` |
| `refresh-interval` | no | `0` | Refresh period; `0` = no refresh |
| `export-vars` | yes | — | Newline-separated ENV_VAR names |
| `vault-passphrase` | no | `''` | Decrypt in-step and export plaintext |
| `fail-on-missing` | no | `true` | Fail the workflow on any fetch error |
| `node-version` | no | `20` | Node.js version for the decrypt helper (>= 18) |

## Outputs

| Output | Description |
|---|---|
| `fetched-count` | Number of secrets successfully fetched |
| `refreshed-count` | Number of secrets refreshed by the refresh step |

## Security notes

- Pass `--fail-on-missing=false` if you want to keep going on
  transient API errors; otherwise the action errors out fast.
- We never log the ciphertexts to keep the action's output
  scannable. If you need to debug, add `set -x` in your workflow.
- The encrypted payload is piped to the decrypt helper on stdin, so it
  never appears in the runner's process table.
- For high-security environments, prefer
  `permissions: contents: read` + a job-scoped token rather than a
  long-lived token in repo secrets.

## License

Apache-2.0
