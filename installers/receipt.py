"""Record exactly which installer and installed program passed the native checks."""
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(package, receipt):
    if package.name != receipt["installer"] or sha256(package) != receipt["sha256"]:
        raise ValueError("Unexpected file or SHA-256")
    if package.suffix == ".dmg":
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(receipt["test_public_key"], validate=True))
        key.verify(base64.b64decode(receipt["test_signature"], validate=True), package.read_bytes())
        print("Detached test signature verified. No Apple identity.")
    print("Installer SHA-256 matched. Use a receipt from the trusted workflow.")


def record():
    installer = Path(os.environ["SP_INSTALLER"]).resolve(strict=True)
    binary = Path(os.environ["SP_BINARY"]).resolve(strict=True)
    info = dict(commit=os.environ["GITHUB_SHA"], run=os.environ["GITHUB_RUN_ID"],
                architecture=platform.machine(), installer=installer.name, sha256=sha256(installer),
                installed_executable_sha256=sha256(binary))
    if sys.platform == "win32":
        if os.environ.get("SP_TEST_CERT_SHA256"):
            info["test_certificate_sha256"] = os.environ["SP_TEST_CERT_SHA256"]
            info["signing"] = "Ephemeral test certificate only"
        else:
            info["signing"] = "Verified Azure publisher with timestamp"
    if sys.platform == "darwin":
        # A one-run key binds the exact disk image to the build receipt. Only
        # the public key and detached signature leave the ephemeral process.
        key = Ed25519PrivateKey.generate()
        info["test_public_key"] = base64.b64encode(key.public_key().public_bytes_raw()).decode()
        info["test_signature"] = base64.b64encode(key.sign(installer.read_bytes())).decode()
        del key
    verify(installer, info)
    Path("receipt.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    print("::notice title=Test installation receipt::" + json.dumps(info))
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print("file=packages/" + installer.name, file=output)
        print("digest=" + info["sha256"], file=output)


if __name__ == "__main__":
    if len(sys.argv) == 3:
        verify(Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text(encoding="utf-8")))
    elif len(sys.argv) == 1:
        record()
    else:
        raise SystemExit("Pass an installer and a trusted receipt.json")
