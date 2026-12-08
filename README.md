# Agent Control Room updates repository (template)

This folder is a **template**. Its files are copied once into the owner's **public** updates repository (for
example `you/agent-control-room-releases`), which is where installed apps download updates from and the only place
that holds the update signing key. Nothing in this folder runs in the source repository: GitHub only runs
workflows from `.github/workflows/` at a repository's root, and this one is under `updates-repo/`.

```
updates-repo/
  README.md                        this file (copy it too, or write your own)
  .github/workflows/publish.yml    the publish workflow: "Run workflow" only
  scripts/publish_update.py        download + check + sign + write latest.json (standard library + cryptography)
  scripts/requirements.txt         cryptography, cffi, pycparser: exact versions, wheels only, SHA-256 hashes
```

## Why it is split this way

Collaborators on the private source repository get **write** access (a personal GitHub account can't give less),
and on the free plan there are no branch protections or environment reviewers for private repositories. Anyone
with write access can edit a workflow there, so a secret stored there is a secret they can read, and a workflow
that publishes from there is one they can make publish anything.

So the source repository's CI builds everything **unsigned** and uploads it as the artifact
`update-bundle-<tag>` (kept 30 days): the installers, `catalog-data.json`, the add-on pack zips, the release notes,
and `bundle.json` with every file's SHA-256 and size, the commit, the run id and the update public key built into
that version. This repository's `publish.yml`, which only its owner can start, then:

1. **fetch** (secret `MAIN_REPO_READ_TOKEN`, read-only): finds the build (the run id you give, or the newest run
   with that tag's bundle), checks it was the `windows` workflow, started by a push or "Run workflow" on `main` or
   the tag, finished successfully, on a commit that is on `main` (and the commit you name in `expect_commit`, if
   you do); downloads the artifact; unpacks only flat, plain, size-capped files; checks every file against
   `bundle.json` (names, sizes, SHA-256, nothing missing, nothing extra; the `.exe` starts like a Windows program,
   the `.msi` like an MSI, the packs' own manifests name the right add-on and version, the catalogue data is valid
   JSON with a version); reads `desktop/src-tauri/tauri.conf.json` **at that commit** and requires its version to
   match the tag and its `plugins.updater.pubkey` to match the bundle. Lists, in the run summary, the files under
   build, workflow and desktop paths that changed since the last published version.
2. **sign** (secrets `TAURI_SIGNING_PRIVATE_KEY` + `_PASSWORD`, no token): installs only the hash-pinned
   `cryptography` wheels (no npm, no pip resolver, no source-repository code), checks everything again, refuses to
   sign unless the key's public key is the one built into the app, then signs in Tauri's minisign format:
   the installers (`.sig`), `catalog-data.json.sig` (trusted comment `purpose:catalog-data`), each pack
   (`<id>-<version>.zip.minisig`) and `addons.json.sig` (the index, merged with the previous one only if that
   one's signature verifies for `addons.json`), and writes `latest.json`.
3. **publish** (`GITHUB_TOKEN` of this repository, `contents: write`): creates the release `<tag>` here with
   those files (`latest.json` last). Pre-release tags (`v1.2.3-rc.1`) never become "latest".

What this does **not** protect against: a collaborator can still change the source code, and whatever is on
`main` is what gets built and then signed when you publish. You are the review step: look at what changed since
the last release (the run summary lists the sensitive files) before you publish, and pass the commit you
reviewed as `expect_commit`.

## One-time setup (owner)

1. **Create the public repository** for releases only, for example `agent-control-room-releases`, with a README
   so it has a first commit and a default branch. Put no other code in it. On a personal account nobody else has
   write access unless you add them; don't.
2. **Copy this folder's contents** to the root of that repository and push:
   ```
   git clone https://github.com/<you>/agent-control-room-releases
   cp -r <source checkout>/updates-repo/. agent-control-room-releases/
   cd agent-control-room-releases && git add -A && git commit -m "Publish workflow" && git push
   ```
   When the template changes in the source repository later, review the diff and copy it again: this repository
   runs its own copy, never the source repository's.
3. **Settings → Secrets and variables → Actions** of the updates repository:
   - secret `TAURI_SIGNING_PRIVATE_KEY`: the whole contents of the private key file from `tauri signer generate`
     (the key whose public half is `plugins.updater.pubkey` in `desktop/src-tauri/tauri.conf.json`);
   - secret `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`: its password;
   - secret `MAIN_REPO_READ_TOKEN`: a **fine-grained** personal access token (github.com → Settings → Developer
     settings → Fine-grained tokens) with **Repository access: Only select repositories → the source repository**
     and the permissions **Actions: Read-only** and **Contents: Read-only** (Metadata: Read-only is added
     automatically). Nothing else. Note its expiry date in your calendar;
   - variable `MAIN_REPO` (Variables tab): `owner/name` of the private source repository.
4. **Settings → Actions → General** of the updates repository: leave "Allow all actions" or restrict to actions
   by GitHub (the workflow only uses `actions/checkout`, `actions/upload-artifact` and `actions/download-artifact`,
   pinned by commit SHA). Under "Workflow permissions" the default read-only token is fine: the publish job asks
   for `contents: write` itself.
5. In the **source** repository: variable `UPDATES_REPO` = `owner/agent-control-room-releases` (the update address
   built into the app), and **delete** the secrets `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`
   and `UPDATES_REPO_TOKEN` there if they were ever added (Settings → Secrets and variables → Actions). Revoke the
   old `UPDATES_REPO_TOKEN` token on github.com too. If a collaborator ever had write access while those secrets
   were there, treat the signing key as exposed: make a new key pair and ship a release users install by hand
   (docs/DESKTOP.md, Updates).

## Publishing an update

After the source repository's build for a version passed (the `release` job's summary prints the exact command):

- In the app: Project settings → *Release a new version* → **Publish update vX.Y.Z** (uses your GitHub CLI login;
  it passes the run id and the built commit), or
- `gh workflow run publish.yml -R <you>/agent-control-room-releases -f tag=vX.Y.Z -f run_id=<run> -f expect_commit=<sha>`, or
- this repository's **Actions → publish → Run workflow**.

Re-running for the same tag replaces the files of that release. Installed apps pick the update up within 6 hours
(or at their next start).

## Trying the checks by hand

```
python3 -I scripts/publish_update.py verify --dir <unzipped update-bundle-vX.Y.Z> --tag vX.Y.Z
```

The source repository's tests (`backend/tests/test_update_publisher.py`) run this script against the app's own
signature checks and a key and signature made by the real `tauri signer`.
