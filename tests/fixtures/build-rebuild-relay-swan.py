#!/usr/bin/env python3
"""Serialize the conffiles from a swan-debian signed-index verification receipt."""
import base64
import gzip
import hashlib
import json
from pathlib import Path
import sys

PACKAGES = ('libstrongswan', 'strongswan-charon', 'strongswan-libcharon', 'strongswan-starter',
            'libcharon-extra-plugins', 'charon-systemd', 'strongswan-swanctl')
CHARON = '/etc/strongswan.d/charon.conf'


def build(provenance):
    blobs, versions = {}, {}
    for version in ('u7', 'u8', 'u9'):
        record = provenance['versions'][version]
        release = {k: record['release'][k] for k in ('url', 'sha256')}
        index = record['indexes']['main/binary-amd64/Packages']['sha256']
        packages = {}
        for name in PACKAGES:
            package = record['packages'][name]
            files = {}
            for path, metadata in package['conffiles'].items():
                data = Path(metadata['path']).read_bytes()
                sha = hashlib.sha256(data).hexdigest()
                md5 = hashlib.md5(data, usedforsecurity=False).hexdigest()
                assert (len(data), sha, md5) == (metadata['size'], metadata['sha256'], metadata['md5'])
                files[path] = dict(sha256=sha, md5=md5, mode=metadata['mode'], uid=metadata['uid'], gid=metadata['gid'])
                if name == 'strongswan-charon' or path in ('/etc/strongswan.conf', '/etc/ipsec.conf') or path.startswith('/etc/strongswan.d/'):
                    blobs[sha] = base64.b64encode(data).decode('ascii')
            packages[name] = dict(version=package['version'], conffiles=files,
                                  deb={k: package['deb'][k] for k in ('signed_filename', 'sha256', 'size')})
        versions[version] = dict(release=release, packagesIndexSha256=index, packages=packages)
    assert versions['u8']['packages']['strongswan-charon']['conffiles'][CHARON] == versions['u9']['packages']['strongswan-charon']['conffiles'][CHARON]
    return dict(blobs=blobs, versions=versions)


if __name__ == '__main__':
    source, output = map(Path, sys.argv[1:])
    archive = build(json.loads(source.read_bytes()))
    with output.open('wb') as dest, gzip.GzipFile(filename='', mode='wb', fileobj=dest, mtime=0) as packed:
        packed.write(json.dumps(archive, sort_keys=True, separators=(',', ':')).encode('ascii'))
