# curl for Dekopon

Gives a [Dekopon](https://github.com/dekopon-agents/dekopon) agent `curl` for reading pages and APIs: one
HTTPS GET a call, only to the hosts you list, with redirects shown and not followed. It can send a login
you choose, which the agent never sees.

## Install

These steps add it to Dekopon's [starter](https://github.com/dekopon-agents/dekopon#try-it). Run them in
the directory `render.py` made.

1. Choose one install method.

   **Local file.** Download the plugin and check it.

   ```sh
   cd providers
   base=https://github.com/dekopon-agents/dekopon-provider-curl/releases/latest/download
   curl -fsSLO "$base/curl-provider.wasm"
   curl -fsSLO "$base/curl-provider.wasm.sha256"
   chmod go-w curl-provider.wasm
   shasum -a 256 -c curl-provider.wasm.sha256
   cd ..
   ```

   In `broker.yaml`, add this under `providers:`

   ```yaml
     - providers/curl-provider.wasm
   ```

   **By digest.** The starter needs `cli-probe` in your set.
   [Install](https://dekopon-agents.github.io/providers/ship/#install)
   `ghcr.io/dekopon-agents/provider-curl` in your full `providers.yaml`.
   In `broker.yaml`, replace the entire `providers:` list with
   `providerSet: {lockPath: providers.lock.yaml, storePath: store}`.

2. For either install, add this under `capabilities:` in `broker.yaml`. List the hosts the agent may read.

   ```yaml
     curl:
       constraints:
         timeoutMs: 10000
         http:
           allowedHosts: [example.com]
           allowedMethods: [GET]
           maxRequests: 1
           maxRequestBytes: 32768
           maxResponseBytes: 262144
       capabilities:
         curl.get: {}
   ```

   A longer answer than that fails. The plugin takes no more than 262,144 bytes of page, whatever you set.

3. Add this to `policies.cedar`. It lets `alice` use the command through the agent `starter`.

   ```cedar
   @id("starter-curl")
   permit(principal == Dekopon::Principal::"alice",
          action == Dekopon::Action::"curl.get",
          resource == Dekopon::Provider::"curl")
   when { context has via && context.via == "dekopon-gatewayd"
        && context has agent && context.agent == "starter" };
   ```

4. In `catalog.yaml`, the agent's `instructions` say it has one command
   and nothing else. Change both: it can also run `curl`,
   starting with `curl --help`.

5. Check the local file install with

   ```sh
   dekopon-brokerd check broker.yaml
   ```

   For a digest install, check the full set in a private directory separate from the live store.

   ```sh
   dekopon-brokerd check broker.yaml --provider-set providers.yaml --store check-store
   ```

   Start the broker and the gateway as the starter shows, and ask.

   ```sh
   dekopon-gatewayd fauxlack post --from alice --in dalice 'What does https://example.com/ say?'
   ```

## Only some paths of a host

The permit covers every path and query on the hosts you list. To allow fewer on one of them, add a rule to
`policies.cedar` that refuses the rest.

```cedar
@id("curl-only-docs")
forbid(principal, action == Dekopon::Action::"curl.get", resource)
when { context has request }
unless { context.request.url.host != "example.com" || context.request.url.path like "/docs/*" };
```

## Give it a login

In the starter, the gateway runs as you and can read the broker's files, tokens too. For a login that
matters, run the broker as a user of its own. You need Dekopon 0.134.0 or later.

Add the API's host to `allowedHosts`, and add this to `broker.yaml`

```yaml
secretMapPath: secrets.yaml
agents:
  starter:
    credentials:
      curl: ["drn:secret:api/token"]
```

and this as `secrets.yaml` beside it, with mode 0600. It says where the token may go. Its `path` is where the
broker keeps the token, in a directory that exists and only the broker's user can write to.

```yaml
apiVersion: dekopon.dev/secret-map/v1alpha1
mapRevision: "1"
secrets:
  - drn: drn:secret:api/token
    destinations: [api.example.com]
    source: {kind: secureFile, path: /etc/dekopon/api-token}
    bindings:
      - id: curl-api-token
        capabilities: [curl.get]
        sink: httpBearer # or httpBasic, with basicUsername
        allowedHosts: [api.example.com]
        allowedMethods: [GET]
        allowedPaths: [{match: exact, path: /v1/thing}]
        allowQuery: false
        maxInjections: 1
```

Then save the token. This asks for it without showing it:

```sh
dekopon-brokerd --config broker.yaml secret set drn:secret:api/token
```

Every `curl` the agent runs now carries that login. A call to another host or path is refused, not sent
without it. `dekopon-brokerd check` warns about each host this shuts off and says what to add.

To give the agent several logins to choose from, list them as `curl: {pick: ["drn:secret:api/token"]}` and
permit each one:

```cedar
@id("starter-curl-api-token")
permit(principal == Dekopon::Principal::"alice",
       action == Dekopon::Action::"secret.use",
       resource == Dekopon::Secret::"drn:secret:api/token")
when { context has via && context.via == "dekopon-gatewayd"
     && context has agent && context.agent == "starter"
     && context.capability == "curl.get" };
```

## What it leaves open

- Whatever a page says goes to the agent, and can steer it.
- A GET is meant only to read, but some servers change things on one.
- Whatever a login opens is shown to the agent. Bind it to the narrowest path that does the job.

## Licence

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), as you choose.

Report a security hole [privately, in the main repository](https://github.com/dekopon-agents/dekopon/security/advisories/new),
not in a public issue. Keep logins and private addresses out of any issue.
