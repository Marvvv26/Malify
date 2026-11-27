# PyInstaller spec: builds Malify.exe (desktop app) and malify-cli.exe (command line;
# a different name because Windows file names are case-insensitive)
# into ONE folder (dist/Malify) that shares a single copy of Python, Qt and YARA.
#   pyinstaller --noconfirm installer/malify.spec
import os
import sys

from PyInstaller.utils.hooks import collect_all

ROOT = SPECPATH + "/.."
sys.path.insert(0, ROOT)
from malify.malware import rulepack  # noqa: E402

# Ship the built-in YARA rules ONLY as an encoded pack: plain-text rules contain malware
# strings that make Defender quarantine the app.
os.makedirs(workpath, exist_ok=True)
builtin_pack = os.path.join(workpath, "builtin.pack")
with open(ROOT + "/malify/rules/builtin.yar", encoding="utf-8") as fh:
    with open(builtin_pack, "wb") as out:
        out.write(rulepack.encode_rules({"builtin.yar": fh.read()}))

datas = [
    (builtin_pack, "malify/rules"),
    (ROOT + "/malify/data", "malify/data"),
    (ROOT + "/malify/gui/assets", "malify/gui/assets"),
]
yara_datas, yara_bins, yara_hidden = collect_all("yara")
excludes = ["tkinter", "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.Qt3DCore",
            "PySide6.QtQuick", "PySide6.QtQml", "PySide6.QtPdf", "PySide6.QtMultimedia", "PySide6.QtCharts",
            "PySide6.QtDataVisualization", "PySide6.QtBluetooth", "PySide6.QtPositioning"]
icon = ROOT + "/malify/gui/assets/malify.ico"


def analysis(script):
    return Analysis([ROOT + script], pathex=[ROOT], datas=datas + yara_datas, binaries=yara_bins,
                    hiddenimports=yara_hidden + ["malify.cli", "malify.gui.window"], excludes=excludes)


gui = analysis("/malify/gui/__main__.py")
cli = analysis("/malify/__main__.py")

gui_exe = EXE(PYZ(gui.pure), gui.scripts, [], exclude_binaries=True, name="Malify", icon=icon,
              console=False, upx=False)
cli_exe = EXE(PYZ(cli.pure), cli.scripts, [], exclude_binaries=True, name="malify-cli", icon=icon,
              console=True, upx=False)

coll = COLLECT(gui_exe, gui.binaries, gui.datas, cli_exe, cli.binaries, cli.datas,
               name="Malify", upx=False)
