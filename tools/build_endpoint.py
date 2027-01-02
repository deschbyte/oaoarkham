"""Build a standalone Arkham Python archive from reviewed runtime sources only."""
import argparse
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    'LICENSE', 'arkham/__main__.py', 'arkham/alert_store.py', 'arkham/alerts.py',
    'arkham/baseline.py', 'arkham/correlation.py', 'arkham/feeds.py', 'arkham/ioc.py',
    'arkham/notify.py',
    'arkham/runner.py', 'arkham/schema.py', 'arkham/collectors/__init__.py',
    'arkham/collectors/event_log.py', 'arkham/collectors/indicators.py',
    'arkham/collectors/persistence.py', 'arkham/collectors/protection_status.py',
)
ENTRY = b'from arkham.runner import main\nraise SystemExit(main())\n'


def build(output):
    output = Path(output).absolute()
    if output.suffix.lower() != '.pyz':
        raise ValueError('output must have a .pyz extension')
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as folder:
        temp = Path(folder) / 'arkham.pyz'
        with ZipFile(temp, 'w') as archive:
            archive.writestr(ZipInfo('__main__.py'), ENTRY)
            # zipimport requires a regular package, not the repo's namespace package.
            archive.writestr(ZipInfo('arkham/__init__.py'), b'')
            for name in FILES:
                source = ROOT / name
                if source.is_symlink() or source.resolve() != source:
                    raise ValueError('unexpected source link: ' + name)
                data = source.read_bytes().replace(b'\r\n', b'\n')
                if name.endswith('.py'):
                    compile(data, name, 'exec')
                archive.writestr(ZipInfo(name), data)
        digest = hashlib.sha256(temp.read_bytes()).hexdigest()
        os.replace(temp, output)
        return digest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    print('SHA256', build(args.output), args.output)
