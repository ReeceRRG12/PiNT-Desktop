# PiNT Desktop private macOS signing pilot

This manual workflow has no release, tag, updater publication or website step.
Never replace a published version. The pilot carries the existing version to
exercise the real packaging recipe. A future public build requires a new
version, fresh verification and separate approval.

## Owner setup

1. Protect main and review changes to every workflow that could target the
   environment. In Settings → Environments create **macos-signing-pilot**.
   Select deployment branches and tags, add only the branch main, no tags.
   Require ReeceRRG12 as reviewer, allow self-review for a solo dispatch and
   disable administrator bypass. Stop if those protections cannot be enforced.
   Never approve a different workflow, an unreviewed SHA or a rerun.
2. Sign in to [Apple Account](https://account.apple.com) with the enrolled
   account and two-factor authentication. Under Sign-In and Security →
   App-Specific Passwords generate a dedicated PiNT Desktop pilot password.
   It is separately revocable and isn't limited to notarization. Use the
   enrolled email and ten-character Team ID from [Membership details](https://developer.apple.com/account).
   Never enter the main account password in GitHub. Revoke this app-specific
   password after the pilot. Keep the password-protected export outside Git.
3. On your own Mac, use authenticated GitHub CLI. Replace the file path,
   run one line at a time and stop on errors. For the interactive prompts enter
   the export password, email, Team ID, app-specific password and finally
   a separate random password of at least 24 ASCII characters saved in a
   password manager. Keep it to open the download. Avoid shell tracing,
   shared sessions, clipboard logs and pasted secret values in commands.

```sh
set -o pipefail
base64 -i '/absolute/path/to/export.p12' | tr -d '\n' | gh secret set MACOS_CERTIFICATE_P12_BASE64 -R ReeceRRG12/PiNT-Desktop -e macos-signing-pilot
gh secret set MACOS_CERTIFICATE_PASSWORD -R ReeceRRG12/PiNT-Desktop -e macos-signing-pilot
gh secret set APPLE_ID -R ReeceRRG12/PiNT-Desktop -e macos-signing-pilot
gh secret set APPLE_TEAM_ID -R ReeceRRG12/PiNT-Desktop -e macos-signing-pilot
gh secret set APPLE_APP_SPECIFIC_PASSWORD -R ReeceRRG12/PiNT-Desktop -e macos-signing-pilot
gh secret set PILOT_ARCHIVE_PASSWORD -R ReeceRRG12/PiNT-Desktop -e macos-signing-pilot
gh secret list -R ReeceRRG12/PiNT-Desktop -e macos-signing-pilot
```

## Approval and acceptance

After owner approval and reviewed integration into main, Reece selects
Actions → Private macOS signing pilot → Run workflow → main → arm64.
Logs and the unsigned build artifact are public. The build uses the normal
dependency recipe with version ranges. Inspect the source, dependency
resolution and candidate before approving the signing job. Keep debug logging
off. Approval allows two submissions to Apple. On failure inspect the step
and Apple submission history before authorizing another dispatch.

The fresh hosted signer uses system tools and isolated Python. It signs
Mach-O files and nested bundles inside out with hardened runtime and secure
timestamps. The spec uses CPython and CustomTkinter/Tk. No JIT, unsigned
executable memory or library validation exception has been demonstrated.
The same team signs Python, Tk, extensions, dylibs and iPerf3. Review actual
launch errors before considering any entitlement change.

Download encrypted-pilot from the successful run within one day. Extract
the Actions wrapper and compare `shasum -a 256 private-pilot.dmg` with the
signing step. Open the encrypted transport image in Finder with the archive
password. Check receipt.json against the approved commit and run
`shasum -a 256 -c SHA256SUMS.txt` inside its mounted volume. Copy both inner
packages to a clean test account. Keep the normal installation, sessions,
preferences and saved data untouched. Extract the ZIP with Archive Utility,
mount the inner DMG and check each copy from a separate empty folder.
Confirm quarantine and normal Finder launch without overriding Gatekeeper.
Check About, UI, imports, offline TLS and a disposable save/reopen. Record
OS, hardware, digests and outcomes. Obtain separate approval for live testing.

Only after successful Apple Silicon acceptance, set the **repository Actions
variable** PILOT_ARM64_ACCEPTED_SHA to the approved full commit SHA, obtain
approval for Intel and dispatch x64 on the same main commit. Repeat on Intel
and remove the variable. Delete the environment secrets when finished.
No workflow step writes a release or grants write access to repository contents.

[Apple signing](https://developer.apple.com/documentation/xcode/creating-distribution-signed-code-for-the-mac)
· [Apple notarization](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)
· [Apple passwords](https://support.apple.com/en-gb/102654)
· [GitHub environments](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)
· [GitHub secrets](https://cli.github.com/manual/gh_secret_set)
· [Artifact access](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts)
