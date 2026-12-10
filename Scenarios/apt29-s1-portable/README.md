# APT29 Scenario 1 portability work

The four `exports/step*.yaml` files are the tested CALDERA adversary UI exports.
Together they describe 30 distinct, ordered abilities: 1 initial VM1 step, 21
later VM1 steps, 5 VM2 steps, and 3 final VM1 steps. `manifest.json` records
their IDs and order without copying command text into the manifest.

**Status: definitions verified on the source server; clean-server validation pending.** The
source ZIP verified all 30 original ability YAML files. This folder now has 12
lab-created definitions in `abilities/` and four importable profiles in
`adversaries/`. The other 18 abilities belong to EMU and are pinned by hash in
`source-files.json`. Source commands match the UI exports: 18 exactly and 12
with whitespace differences only. `payload-requirements.json` records eight
declared payload names and their source-server locations. The source-server
definition check found 0 files to copy and 16 already present. The eight-file
source-lab payload archive was exported and checksum-verified; it remains
ignored by Git. Nonsecret fact defaults are included;
passwords are prompted for when creating a local CALDERA source.

## Inventory the source CALDERA server

Run `audit_caldera.py` against the CALDERA checkout used for the successful
operation. It reads ability definitions from `data/abilities` and enabled plugin
directories, checks every ID in `manifest.json`, and records declared payload
names and locations. It does not copy ability commands, scripts, credentials,
agent binaries, or operation results into its output.

On the Windows host, copy the two small audit files to the CALDERA Ubuntu VM:

```powershell
Set-Location 'C:\Users\darre\Documents\WazuhAutomation\Scenarios\apt29-s1-portable'
scp .\audit_caldera.py test@10.77.29.10:~/audit_caldera.py
scp .\manifest.json test@10.77.29.10:~/apt29-manifest.json
```

On the CALDERA VM:

```bash
~/caldera/venv/bin/python ~/audit_caldera.py \
  --caldera-root ~/caldera \
  --manifest ~/apt29-manifest.json \
  --output ~/apt29-server-audit.json \
  --export-dir ~/apt29-ability-source
```

If all 30 definitions match the exports, the audit also creates
`~/apt29-ability-source.zip` with only the original ability YAML files and
metadata. If some are missing or differ, it stops before creating the ZIP;
review the JSON report first. Copy whichever files were produced to the
Windows host for review:

```powershell
Set-Location 'C:\Users\darre\Documents\WazuhAutomation\Scenarios\apt29-s1-portable'
scp test@10.77.29.10:~/apt29-server-audit.json .\apt29-server-audit.json
scp test@10.77.29.10:~/apt29-ability-source.zip .\apt29-ability-source.zip
```

If this CALDERA installation uses a different Python environment, use its
Python interpreter with PyYAML installed. The repository ignores the audit
report so source-host paths are not accidentally committed.
The ZIP is also ignored by Git until its commands, payload references, and
redistribution status have been reviewed. Ability YAML contains commands;
inspect it for any embedded credentials before sharing or publishing the ZIP.

### Payload inventory and uploader patch

The corrected server audit located all eight declared payloads. Their paths
and provisioning notes are recorded in `payload-requirements.json`. The first
audit had missed six names because it did not read the older `executors`
format; the current `audit_caldera.py` reads both formats.

| Declared payload | Destination setup |
| --- | --- |
| `upload.ps1` | Obtain the matching unmodified base and apply `patch_upload.py`; verify the patched hash. |
| `Get-Screenshot.ps1` | Stage the script from the compatible EMU payload set. |
| `Modified-SysInternalsSuite.zip` | Supply the lab archive separately and review its contents and redistribution terms. |
| `apt29-lab-sandcat.scr` | Build the lab agent for the destination CALDERA server. |
| `sandcat.go-windows` | Build or stage the plain Windows agent using the destination Sandcat plugin. |
| `dmevals.local.pfx` | Create a synthetic lab certificate and private key for the destination. |
| `monkey.png` | Stage a benign test image. |
| `rar.exe` | Obtain the required RAR executable under its own license. |

The eight source-server paths are in `payload-requirements.json`. The Windows VMs
also need the separate endpoint tools and staging directories listed in
`../../docs/apt29-isolated-lab-setup.md`.

The tested `upload.ps1` accepts an optional `AgentPaw` and sends it as
`X-Request-ID`. This repository provides `patch_upload.py` rather than
redistributing the full uploader. It accepts only the matching unmodified
base script, saves a backup, and verifies the result against the tested lab
script. On a destination CALDERA server that already has the base uploader:

```bash
~/caldera/venv/bin/python patch_upload.py ~/caldera/plugins/emu/payloads/upload.ps1
```

`check_bundle.py --caldera-root ~/caldera --check-payloads` checks that all
eight declared payload paths contain files and that the uploader has this
exact patch. `payload_bundle.py` exports all eight source-server files into a
separate archive with SHA-256 checksums, then verifies the archive before
installing it elsewhere. Exporting the tested agent binaries reproduces the
source lab's CALDERA address; rebuild them if the destination server address
changes. Review redistribution terms for the archive and RAR. Do not commit
the private key, generated agents, RAR, or staged data.

### Export the eight lab payloads

Run this on the tested source CALDERA VM after copying the current definitions
folder there:

```bash
~/caldera/venv/bin/python ~/apt29-portability-check/apt29-s1-portable/payload_bundle.py export \
  --caldera-root ~/caldera --output ~/apt29-s1-lab-payloads.zip
```

Copy the local-only archive to the Windows host:

```powershell
scp test@10.77.29.10:~/apt29-s1-lab-payloads.zip .\apt29-s1-lab-payloads.zip
```

On a separate, compatible CALDERA destination, copy the archive there and
check it before installing. The installer refuses different existing files;
it patches an existing uploader only if it matches the tested base. It saves
that base as `upload.ps1.before-agent-paw`.

```bash
~/caldera/venv/bin/python payload_bundle.py install --caldera-root ~/caldera \
  --archive ~/apt29-s1-lab-payloads.zip
~/caldera/venv/bin/python payload_bundle.py install --caldera-root ~/caldera \
  --archive ~/apt29-s1-lab-payloads.zip --apply
```

The archive contains the lab certificate's private key, Sandcat binaries,
RAR, and the other four files. Keep it out of Git and transfer it only inside
the authorized lab. For a different server address, build destination agents
instead of using the two source binaries.

### Create the seven lab facts

`facts.example.yml` is the Git-trackable CALDERA source example. It has all
seven traits and uses `example123` for both password facts. Replace the example
passwords and verify the other values for each destination lab before selecting
it for an operation. The actual generated `apt29-s1-lab-facts.yml` remains
ignored by Git because it contains the passwords entered at the prompts.

`facts.example.json` now contains the known nonsecret values from this lab:
VM1 profile `TestAccount1`, VM2 host `NASHUA`, pivot account
`APT29\\APT29LabUser`, VM2 session ID `1`, and the SCRANTON share
`\\\\10.77.29.20\\APT29Share`. Confirm the session ID with `query user` on VM2.
The two passwords are deliberately absent. To create a CALDERA source, run
this on the destination server with the bundle present:

```bash
~/caldera/venv/bin/python make_fact_source.py --output ~/apt29-s1-lab-facts.yml
```

Press Enter to accept each displayed nonsecret default and type the two
current passwords at the hidden prompts. The resulting source has all seven
facts with score 1. If you generated it on the Windows host, copy that private
file to the CALDERA VM first:

```powershell
scp .\apt29-s1-lab-facts.yml test@10.77.29.10:~/apt29-s1-lab-facts.yml
```

Inspect it locally, then install it on Ubuntu and restart CALDERA:

```bash
install -m 600 -D ~/apt29-s1-lab-facts.yml ~/caldera/data/sources/apt29-s1-lab-facts.yml
```

Select **APT29 S1 Lab Facts** as the fact source when creating each operation.
The generated YAML contains passwords in plain text; keep it private and do
not commit it. CALDERA supplies `#{server}` and `#{paw}` at runtime.

## Prepared definitions and installer

`check_bundle.py` validates the four profiles, all 30 source references, the
12 bundled custom ability hashes, and the eight declared payload names. Run
it locally with Python and PyYAML:

```text
python check_bundle.py
```

`package_bundle.py` creates `apt29-s1-definitions.zip` from an explicit list
of these definitions and tools. It excludes the source-server audit, original
ability ZIP, the local payload archive, generated fact source, and the copied
uploader body. The output ZIP is ignored by Git:

```text
python package_bundle.py --force
```

Review the generated ZIP before sharing it; the ability YAML files contain
the scenario commands.

Before publishing, copy that ZIP to the existing source CALDERA VM and run a
read-only comparison. From Windows in this folder:

```powershell
scp .\apt29-s1-definitions.zip test@10.77.29.10:~/apt29-s1-definitions.zip
```

On Ubuntu:

```bash
mkdir -p ~/apt29-portability-check
~/caldera/venv/bin/python -m zipfile -e ~/apt29-s1-definitions.zip ~/apt29-portability-check
~/caldera/venv/bin/python ~/apt29-portability-check/apt29-s1-portable/check_bundle.py \
  --caldera-root ~/caldera --check-payloads
~/caldera/venv/bin/python ~/apt29-portability-check/apt29-s1-portable/install_definitions.py \
  --caldera-root ~/caldera
```

These commands do not install or run an ability. The first checks the 18 EMU
definitions and eight payload paths; the second reports definition conflicts.

`install_definitions.py` installs only the 12 custom abilities and four
adversaries. It checks the destination EMU plugin's 18 ability hashes, refuses
conflicting files, and performs a dry run by default. It accepts CALDERA's
`adversary_id` field as an alias for the exported `id` when every other field
matches. Use a compatible CALDERA installation with EMU, Stockpile, and
Sandcat enabled. On another CALDERA server, with this repository copied there
and CALDERA stopped:

```bash
cd ~/WazuhAutomation/Scenarios/apt29-s1-portable
~/caldera/venv/bin/python check_bundle.py --caldera-root ~/caldera
~/caldera/venv/bin/python install_definitions.py --caldera-root ~/caldera
~/caldera/venv/bin/python install_definitions.py --caldera-root ~/caldera --apply
~/caldera/venv/bin/python payload_bundle.py install --caldera-root ~/caldera \
  --archive ~/apt29-s1-lab-payloads.zip
~/caldera/venv/bin/python payload_bundle.py install --caldera-root ~/caldera \
  --archive ~/apt29-s1-lab-payloads.zip --apply
~/caldera/venv/bin/python check_bundle.py --caldera-root ~/caldera --check-payloads
```

The definitions installer does not copy payloads or fact values. Use the
separate payload archive and generated fact source above, then restart CALDERA
before running a stage. `#{server}` and `#{paw}` come from CALDERA.
Run the four adversaries on the intended VM1, VM1, VM2, and VM1 agents in
order. Select the prepared fact source for each operation and verify the
agent, group, privilege, and host before starting it. Wazuh agent IDs are
deployment-specific and are configured in the collector separately.

## Remaining clean-server acceptance checks

- Install the four profiles and 12 custom abilities on a compatible CALDERA
  server and confirm the 18 pinned EMU definitions match.
- Provision all eight payloads, rebuild both Sandcat agents if the server
  address differs, and rerun the payload checksum and uploader checks. The
  private payload archive is intentionally outside Git.
- Create a private fact source with all seven required traits and positive
  scores. Replace `example123`, verify the VM2 session ID and share, and select
  the source for each operation. The definitions installer does not check
  whether a fact source has been selected in CALDERA.
- Prepare the Windows VMs using the isolated-lab guide, then execute and
  inspect the four stages in VM1, VM1, VM2, VM1 order.

The source ZIP and audit JSON remain ignored by Git. This folder can be
published as a reproducible setup guide and tooling; the clean-server run is
still needed before claiming that the complete scenario has been validated.
