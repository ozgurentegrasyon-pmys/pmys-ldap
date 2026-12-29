import base64
import json
import os
import pwd
import re
import resource
import subprocess
import sys
import tempfile
from pathlib import Path


def run(arguments):
    result = subprocess.run(arguments, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError("LDAP hazırlık adımı başarısız: " + arguments[0])
    return result.stdout.strip()


def quoted(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def ldif_entry(dn, attributes):
    values = [("dn", dn), *attributes]
    return (
        "\n".join(key + ":: " + base64.b64encode(value.encode()).decode() for key, value in values)
        + "\n\n"
    )


def main():
    os.umask(0o077)
    _, descriptor_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(
        resource.RLIMIT_NOFILE,
        (
            min(4096, descriptor_limit) if descriptor_limit != resource.RLIM_INFINITY else 4096,
            descriptor_limit,
        ),
    )
    base = os.environ.get("LDAP_BASE_DN", "")
    bind = os.environ.get("LDAP_USER_DN", "")
    password = os.environ.get("LDAP_PASSWORD", "")
    if not re.fullmatch(r"dc=[A-Za-z0-9-]+(?:,dc=[A-Za-z0-9-]+)+", base):
        raise RuntimeError("LDAP_BASE_DN geçerli bir yerel dizin kökü olmalı")
    if not re.fullmatch(r"cn=[A-Za-z0-9_-]+," + re.escape(base), bind):
        raise RuntimeError("LDAP_USER_DN dizin kökü altındaki yönetici olmalı")
    if len(password) < 24 or any(character in password for character in "\x00\r\n"):
        raise RuntimeError("LDAP_PASSWORD için en az 24 karakterlik kalıcı bir parola gereklidir.")
    account = pwd.getpwnam("openldap")
    storage = Path("/var/lib/ldap")
    storage.mkdir(mode=0o700, parents=True, exist_ok=True)
    storage.chmod(0o700)
    os.chown(storage, account.pw_uid, account.pw_gid)
    runtime = Path("/run/pmys-ldap")
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chown(runtime, account.pw_uid, account.pw_gid)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf8", dir=runtime) as secret:
        secret.write(password)
        secret.flush()
        password_hash = run(["slappasswd", "-T", secret.name])

    tls = os.environ.get("PMYS_LDAP_TLS") == "1"
    listeners = "ldap://0.0.0.0:389/"
    transport = []
    permissions = []
    if tls:
        listeners += " ldaps://0.0.0.0:636/"
        transport = [
            "TLSCACertificateFile /var/lib/ldap/tls/ca.crt",
            "TLSCertificateFile /var/lib/ldap/tls/server.crt",
            "TLSCertificateKeyFile /var/lib/ldap/tls/server.key",
            "TLSVerifyClient demand",
            "TLSProtocolMin 3.3",
        ]
        permissions = [
            "access to dn.subtree="
            + quoted("ou=Organizations," + base)
            + " attrs=entry,objectClass,uid,uidNumber,gidNumber,cn,gecos,homeDirectory,loginShell,"
            "entryUUID,modifyTimestamp,pwdAccountLockedTime,shadowExpire",
            "  by dn.exact=" + quoted(bind) + " manage",
            "  by self read",
            "  by tls_ssf=128 read",
            "  by * none",
        ]

    def configuration(database):
        lines = [
            "include /etc/ldap/schema/core.schema",
            "include /etc/ldap/schema/cosine.schema",
            "include /etc/ldap/schema/nis.schema",
            "include /etc/ldap/schema/inetorgperson.schema",
            "pidfile /run/pmys-ldap/slapd.pid",
            "argsfile /run/pmys-ldap/slapd.args",
            "modulepath /usr/lib/ldap",
            "moduleload back_mdb",
            "moduleload ppolicy",
            "threads 4",
            *transport,
            "database mdb",
            "maxsize 1073741824",
            "suffix " + quoted(base),
            "rootdn " + quoted(bind),
            "rootpw " + quoted(password_hash),
            "directory " + quoted(str(database)),
            "index objectClass eq",
            "index uid,cn,member eq",
            "access to attrs=userPassword",
            "  by dn.exact=" + quoted(bind) + " manage",
            "  by self write",
            "  by anonymous auth",
            "  by * none",
            *permissions,
            "access to *",
            "  by dn.exact=" + quoted(bind) + " manage",
            "  by self read",
            "  by * none",
            "overlay ppolicy",
            "ppolicy_default " + quoted("cn=default,ou=Policies," + base),
            "ppolicy_hash_cleartext",
        ]
        return "\n".join(lines) + "\n"

    database = storage / "db"
    identity = {"base_dn": base, "bind_dn": bind}
    if database.exists():
        if (
            not (database / "data.mdb").is_file()
            or json.loads((database / ".pmys-identity.json").read_text()) != identity
        ):
            raise RuntimeError("Kalıcı LDAP verisinin dizin kimliği yapılandırmayla uyuşmuyor")
    else:
        with tempfile.TemporaryDirectory(prefix=".pmys-init-", dir=storage) as staging:
            staging = Path(staging)
            staged_database = staging / "db"
            staged_database.mkdir(mode=0o700)
            staged_config = staging / "slapd.conf"
            staged_config.write_text(configuration(staged_database))
            entries = ldif_entry(
                base,
                [
                    ("objectClass", "top"),
                    ("objectClass", "dcObject"),
                    ("objectClass", "organization"),
                    ("dc", base.split(",", 1)[0][3:]),
                    ("o", "PMYS"),
                ],
            )
            entries += ldif_entry(
                bind,
                [
                    ("objectClass", "organizationalRole"),
                    ("cn", bind.split(",", 1)[0][3:]),
                ],
            )
            for name in ("Organizations", "Policies"):
                entries += ldif_entry(
                    "ou=" + name + "," + base, [("objectClass", "organizationalUnit"), ("ou", name)]
                )
            entries += ldif_entry(
                "cn=default,ou=Policies," + base,
                [
                    ("objectClass", "organizationalRole"),
                    ("objectClass", "pwdPolicy"),
                    ("cn", "default"),
                    ("pwdAttribute", "userPassword"),
                    ("pwdLockout", "TRUE"),
                    ("pwdMaxFailure", "5"),
                    ("pwdLockoutDuration", "300"),
                    ("pwdCheckQuality", "0"),
                    ("pwdMaxAge", "0"),
                    ("pwdMinAge", "0"),
                    ("pwdAllowUserChange", "TRUE"),
                    ("pwdMustChange", "FALSE"),
                    ("pwdSafeModify", "FALSE"),
                ],
            )
            seed = staging / "seed.ldif"
            seed.write_text(entries)
            run(["slapadd", "-f", str(staged_config), "-l", str(seed)])
            (staged_database / ".pmys-identity.json").write_text(json.dumps(identity))
            for path in [staged_database, *staged_database.iterdir()]:
                os.chown(path, account.pw_uid, account.pw_gid)
                path.chmod(0o700 if path.is_dir() else 0o600)
            staged_database.replace(database)
    config = runtime / "slapd.conf"
    config.write_text(configuration(database))
    os.chown(config, account.pw_uid, account.pw_gid)
    config.chmod(0o600)
    run(["slaptest", "-f", str(config), "-u"])
    os.environ.pop("LDAP_PASSWORD", None)
    os.execvp(
        "slapd",
        [
            "slapd",
            "-d",
            "0",
            "-f",
            str(config),
            "-h",
            listeners,
            "-u",
            "openldap",
            "-g",
            "openldap",
        ],
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
