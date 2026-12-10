"""Build the portable IPAtlas application with reproducible ZIP metadata."""
from pathlib import Path
from zipfile import ZipFile, ZipInfo

root = Path(__file__).resolve().parents[1]
with ZipFile(root / "ipatlas.pyz", "w") as archive:
    archive.writestr(ZipInfo("__main__.py"), "from ipatlas.__main__ import main\nraise SystemExit(main())\n")
    for module in sorted((root / "ipatlas").glob("*.py")):
        archive.writestr(ZipInfo(module.relative_to(root).as_posix()), module.read_bytes())
