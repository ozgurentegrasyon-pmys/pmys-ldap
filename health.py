#!/usr/bin/python3
import os
import subprocess
import tempfile

with tempfile.NamedTemporaryFile(mode="w", encoding="utf8") as password:
    password.write(os.environ.get("LDAP_PASSWORD", ""))
    password.flush()
    result = subprocess.run(
        [
            "ldapsearch",
            "-x",
            "-H",
            "ldap://127.0.0.1:389",
            "-D",
            os.environ.get("LDAP_USER_DN", ""),
            "-y",
            password.name,
            "-b",
            os.environ.get("LDAP_BASE_DN", ""),
            "-s",
            "base",
            "dn",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=4,
        check=False,
    )
raise SystemExit(result.returncode)
