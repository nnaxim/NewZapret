"""Package committed Windows binaries and user files without executing them."""
from pathlib import Path
import hashlib
import subprocess
import sys
import zipfile


ROOT = Path(__file__).resolve().parents[1]
PROGRAMS = ("NewZapret.exe", "NewZapret_install_service.exe", "NewZapret_delete_service.exe")
FILES = (*PROGRAMS, "sites.txt", "README.md", "HOTSPOT.md", "LICENSE")
FOLDER = "NewZapret/"


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def package(revision, output):
    commit = git("rev-parse", "--verify", "--end-of-options", revision + "^{commit}").decode().strip()
    git("-c", "core.autocrlf=false", "archive", "--format=zip", "--prefix=" + FOLDER,
        "--output=" + str(output), commit, "--", *FILES)
    with zipfile.ZipFile(output) as archive:
        corrupt = archive.testzip()
        if corrupt:
            raise ValueError(f"Corrupt file: {corrupt}")
        if {n for n in archive.namelist() if not n.endswith("/")} != {FOLDER + f for f in FILES}:
            raise ValueError("Unexpected ZIP contents")
        for name in FILES:
            if not archive.getinfo(FOLDER + name).file_size:
                raise ValueError(f"Empty file: {name}")
        for name in PROGRAMS:
            data = archive.read(FOLDER + name)
            if not data.startswith(b"MZ") or data != git("show", f"{commit}:{name}"):
                raise ValueError(f"Missing or modified executable: {name}")
            print(f"{hashlib.sha256(data).hexdigest()}  {name}")
    print(f"Verified {output.name} at {commit}")


if __name__ == "__main__":
    revision = sys.argv[1] if len(sys.argv) > 1 else "HEAD"
    package(revision, Path.cwd() / "NewZapret-Windows-x64.zip")
