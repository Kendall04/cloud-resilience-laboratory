#!/usr/bin/env python3
"""The backup logins and the instance identity that the image bootstrap uses.

The bootstrap creates both logins with generated passwords on the host's own new database; no other tool
provisions credentials. The identity document comes only from IMDSv2 on the instance itself.
"""
import json
import urllib.request

LOGINS = ('td_backup_dev', 'td_verify_dev')


def require(ok, code):
    if not ok:
        raise ValueError(code)


class HostPort:
    def identity(self):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        token = opener.open(urllib.request.Request('http://169.254.169.254/latest/api/token', data=b'', method='PUT',
            headers={'X-aws-ec2-metadata-token-ttl-seconds': '60'}), timeout=3).read(4097).decode()
        require(0 < len(token) <= 4096, 'IMDS_TOKEN_INVALID')
        raw = opener.open(urllib.request.Request('http://169.254.169.254/latest/dynamic/instance-identity/document',
            headers={'X-aws-ec2-metadata-token': token}), timeout=3).read(65537)
        require(len(raw) <= 65536, 'IMDS_IDENTITY_TOO_LARGE')
        return json.loads(raw)
