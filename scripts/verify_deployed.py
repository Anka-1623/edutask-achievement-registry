"""Compiles contracts/v4 and contracts/v5 and compares each, byte for byte, with the bytecode on Fuji."""
import json
import pathlib
import sys
import urllib.request

import solcx
import solcx.install

DEPLOYED = {
    "v4": "0x1abD52fec0f7D1E188f13de049D61E4AAFf319f8",
    "v5": "0xffA82B8AaFC21dB7eaFF1F2DD1b55cc5eC1b6Cd1",
}
RPC = "https://api.avax-test.network/ext/bc/C/rpc"
SOLC = "0.8.24"
ROOT = pathlib.Path(__file__).resolve().parent.parent

solcx.install.BINARY_DOWNLOAD_BASE = "https://binaries.soliditylang.org/{}-amd64/{}"
if SOLC not in [str(v) for v in solcx.get_installed_solc_versions()]:
    solcx.install_solc(SOLC)


def compiled(version):
    # compile_source feeds solc through stdin, as at deployment; the file name is part of the metadata hash.
    source = (ROOT / "contracts" / version / "AchievementRegistry.sol").read_text(encoding="utf-8")
    out = solcx.compile_source(source, output_values=["bin-runtime"], solc_version=SOLC)
    return next(v["bin-runtime"] for k, v in out.items() if k.endswith(":AchievementRegistry"))


def on_chain(address):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getCode", "params": [address, "latest"]}).encode()
    req = urllib.request.Request(RPC, body, {"Content-Type": "application/json", "User-Agent": "verify-deployed"})
    return json.load(urllib.request.urlopen(req, timeout=30))["result"][2:]


ok = True
for version, address in DEPLOYED.items():
    local, chain = compiled(version), on_chain(address)
    same = bool(chain) and local == chain
    ok = ok and same
    print(f"{version} {address}: local {len(local) // 2} bytes, on-chain {len(chain) // 2} bytes: {'IDENTICAL' if same else 'DIFFERENT'}")
sys.exit(0 if ok else 1)
