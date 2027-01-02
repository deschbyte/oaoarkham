# Windows endpoint pilot

Build on a trusted checkout with Python 3.13. No package downloads are needed.

```powershell
python -B -m unittest discover -s tests -p test_endpoint_package.py -v
python -B tools/build_endpoint.py "$env:TEMP\Arkham.pyz"
```

Distribute only `Arkham.pyz` through an approved channel. The builder includes the MIT license and an explicit list of runtime modules. Update that list when adding imports. The printed SHA-256 checks transfer integrity against a separately trusted value, not publisher identity. Use your organization's signed deployment process before client rollout.

On a clean Windows test machine with Python 3.13 and Windows PowerShell, place the archive in an administrator-managed, read-only application directory. From a different directory, under the intended monitoring account:

```powershell
$app = "$env:ProgramFiles\Arkham\Arkham.pyz"
python -I -B $app --help
python -I -B $app alerts
python -I -B $app scan
python -I -B $app scan
```

Use a trusted, absolute Python executable path for managed launches. Confirm that a fresh profile starts empty, learns its own baseline, reports missing coverage and retains local changes on the second run. Security log access requires appropriate rights. Use the same account and privilege context across scans. Do not copy an existing profile's baselines, alerts, event cursors, credentials or scheduled tasks. Keep `%LOCALAPPDATA%\Arkham` private; evidence may contain sensitive information.

This archive is not an installer. Python, Sysmon, startup configuration, commercial feed authorization, refresh scheduling and key enrollment are separate deployment prerequisites where applicable. Do not reuse the pilot updater: it references a development checkout. Validate updates, rollback and uninstall on a second endpoint before wider deployment.
