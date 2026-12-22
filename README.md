# @netaro/cli

`netaro` is the Netaro command line for people and agents, and the local MCP server (`netaro mcp`). It talks to the Netaro sandbox by default, keeps secrets in the macOS keychain and never prints them, and its exit codes say whether money moved.

```bash
npm i -g @netaro/cli
netaro --help
```

Without a keychain (Linux, a server, a container), secrets go in plain-text files only your user can read, under `~/.config/netaro`, and the CLI says so when it writes one. `NETARO_CONFIG_DIR` moves them.

Netaro is in early access: start with `netaro request-access`.

Docs: https://docs.netaro.xyz/guides/cli and https://docs.netaro.xyz/guides/mcp-setup. Requires Node.js 22 or later.

## License

Licensed under Apache 2.0. The Netaro name and logo are not included.

The published file includes code from other packages; their licences are in `dist/THIRD-PARTY-LICENSES.txt`.

## Releasing

Releases use npm trusted publishing: no token and no repository secret. A `v<version>` tag runs `.github/workflows/release.yml` (npm ci, build, test, then `npm stage publish`); the version goes live once a maintainer approves it with 2FA. Provenance is added by trusted publishing itself.

npm can set up trusted publishing only on a package that exists, so version 0.1.0 is published once by hand (npm 11.15.0 or later; the `@netaro` npm organization must exist). In a folder holding this package's files:

```bash
git init -b main && git add -A && git commit -m "@netaro/cli 0.1.0"
gh repo create yash-netaro/netaro-cli --public --source . --push
npm ci && npm run build && npm test
npm login
npm publish --access public                  # asks for your 2FA code
```

Before the next release (the trust setting expires if nothing is published through it within 2 days):

```bash
npm trust github @netaro/cli --file release.yml --repo yash-netaro/netaro-cli --allow-stage-publish
```

Then on npmjs.com, in the package's Settings → Publishing access, choose "Require two-factor authentication and disallow tokens".

Each later release:

```bash
npm version patch                            # 0.1.1: commits and tags v0.1.1
git push --follow-tags
npm stage list @netaro/cli                   # once the release workflow has finished
npm stage approve <stage-id>                 # asks for your 2FA code
```
