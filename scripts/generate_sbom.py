#!/usr/bin/env python3
"""Generate a reviewed inventory of shipped files and direct requirements."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BOM = ROOT / 'sbom.cdx.json'
# Review every changed file and its dependency implications before updating these hashes.
REVIEWED = {'README.md': 'f050098cf2ad1ea2f3662d269b1c12b38c1e76dbcbd6540d633bcf7623e4c2ae', 'README.md~': '6622ae809a17fdaaf31fb97b73c1b6b2aab8e2e3529c42f1ad8f0d9bdd927d80', 'examplehostslist.txt': 'd744cc741528bbe67aa7fc27d90e49854d03e8b44b35c6addf372543bee0b998', 'exampleresults.csv': '6b09ff0438b2a4a5455c08e63fa74de6c6099cb2a1dacdf761fd860be6c52384', 'exe/API-MS-Win-Core-LocalRegistry-L1-1-0.dll': '120acf5a7ec453ed4d85e6ba2153729ba6ba531d4be92eaa25ceb566f5f1ffe7', 'exe/API-MS-Win-Core-ProcessThreads-L1-1-0.dll': 'dc18c40b75e849c6a2b032939f0da77f39f49393bbda7d01897ec88e74f404c5', 'exe/API-MS-Win-Security-Base-L1-1-0.dll': '3a8e97f9ed0ed3795942d3ffc1ee5203742b7594ddb7dc2310c9b0750136c03a', 'exe/KERNELBASE.dll': 'eae54b09fca7d9a7f26bf3cc30ecdf0e58555f21dea1a6a3f1d58554dbe86598', 'exe/POWRPROF.dll': 'd926530c659ddaf80770663f46f1efd94ffb4aab475c4e3367cb531af4a734e1', 'exe/_ctypes.pyd': 'd14315cf03aa7d96b714bfc13f7990ec245d205e4a5f9f002d2805e369199239', 'exe/_hashlib.pyd': '6f8a2f7fe1a702521706fcbe82592ac24e8c897f5bf47f798122dbd0b109c2a6', 'exe/_socket.pyd': '235cc97584c3d31e5f3146121f64699d30cf372a86868ea755a9a0afa6c56144', 'exe/_ssl.pyd': '360b506df81ffc0b49ac15924314fa549084227b998b202572eed90b695dfd3a', 'exe/bz2.pyd': '2e54bdd269ceaba1368298407245787de76f25210fed08e3338de9f8a579dcf7', 'exe/get_wmi_info.exe': '8fec41774646c68c46cc05c6ca53fd4d8c08dcf3b71d77d035b91c4228baa4b6', 'exe/library.zip': '0ddcd528a68846d51c82ccb0f541ea9bbd5acb1f287a87291cdc525e68db50f7', 'exe/msvcr90.dll': 'ed0170d3de86da33e02bfa1605eec8ff6010583481b1c530843867c1939d2185', 'exe/netscan.exe': 'cb112c55da9474077d76aa38084c011372d39a4dc52bc1c9f8115afabd069347', 'exe/python27.dll': 'dd0777b494170d479af2ec1996679f1a2585b758bb151cf95b719fd8d4f1d20c', 'exe/pywintypes27.dll': 'aea2a3429fcba45637832577db9b32dde2a4929cad7114410a6c6990409be477', 'exe/select.pyd': 'edccb048476f4b029eb3e675b16e0cfbe0bbc4d795977e4c7fcf6ae520d453f1', 'exe/unicodedata.pyd': 'babac4908787ca7b033e8fa1612e04dea5456bcc97714e732138ddeb3888cd1b', 'exe/w9xpopen.exe': '1a4173ad49485b79cf47522ec0ee792f0c20b1c0be652d2bf34bbe90c555f933', 'exe/win32api.pyd': 'f8032e09d9b5146edd352bc94b65b3fe43f03f9e5e0417cbcb163639f954491d', 'exe/win32evtlog.pyd': '8cc805b195ca573f0760d2a1c29a3e6cac95b4dfda6fc676056d21ee5b8b2bde', 'hostsdata.csv': '6b09ff0438b2a4a5455c08e63fa74de6c6099cb2a1dacdf761fd860be6c52384', 'python/get_wmi_info.py': 'bed0152f0bd5296c513bceb3ed829cb153faa0efe9a29baeff94b177e4495ed8', 'python/netscan.exe': 'cb112c55da9474077d76aa38084c011372d39a4dc52bc1c9f8115afabd069347', 'python/setup.py': '69b7a9a3edfff83414e19f31147e05c1a6cb4733c176674f80196e956e76ae2c'}
SUPPORT = {'sbom.cdx.json', 'scripts/generate_sbom.py', '.github/workflows/sbom.yml', 'SBOM.md'}


def generate():
    tracked = subprocess.check_output(['git', 'ls-files', '--stage', '-z'], cwd=ROOT)
    for record in tracked.split(b'\0'):
        if not record:
            continue
        metadata, path = record.split(b'\t', 1)
        mode, _, stage = metadata.split()
        name = os.fsdecode(path)
        if mode != b'100644' or stage != b'0' or name not in set(REVIEWED) | SUPPORT:
            raise ValueError(f'Unreviewed tracked file: {name!r}; review and update inventory scope.')
    for name, digest in REVIEWED.items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f'{name} changed: review dependencies and update reviewed hash and inventory.')
    root = 'repository:sodejm/get-WMI-info'
    files = sorted(name for name in REVIEWED if name.startswith(('exe/', 'python/')))
    components = [{'type': 'file', 'bom-ref': 'file:' + name, 'name': name,
                   'hashes': [{'alg': 'SHA-256', 'content': REVIEWED[name]}]} for name in files]
    components += [
        {'type': 'framework', 'bom-ref': 'runtime:python2.7', 'name': 'Python', 'version': '2.7', 'description': 'Runtime family inferred from shipped python27.dll and Python 2 source; exact patch version unknown.'},
        {'type': 'library', 'bom-ref': 'pkg:pypi/py2exe', 'name': 'py2exe', 'purl': 'pkg:pypi/py2exe', 'description': 'Build dependency imported by setup.py; version unpinned.'},
        {'type': 'application', 'bom-ref': 'tool:wmic', 'name': 'WMIC', 'description': 'External Windows command invoked by the application; version unknown.'},
    ]
    deps = [{'ref': root, 'dependsOn': sorted(c['bom-ref'] for c in components)}]
    deps.extend({'ref': 'file:' + name} for name in files)
    deps.extend({'ref': ref} for ref in ['runtime:python2.7', 'pkg:pypi/py2exe', 'tool:wmic'])
    bom = {'$schema': 'https://cyclonedx.org/schema/bom-1.6.schema.json', 'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
           'metadata': {'component': {'type': 'application', 'bom-ref': root, 'name': 'get-WMI-info', 'externalReferences': [{'type': 'vcs', 'url': 'https://github.com/sodejm/get-WMI-info'}]}}, 'components': components, 'dependencies': deps}
    return (json.dumps(bom, indent=2) + '\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    try:
        expected = generate()
        if args.check:
            if not BOM.is_file() or BOM.read_bytes() != expected:
                raise ValueError('SBOM missing or stale; regenerate after reviewing dependencies.')
        else:
            BOM.write_bytes(expected)
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print('SBOM current' if args.check else 'SBOM generated')
    return 0


if __name__ == '__main__':
    sys.exit(main())
