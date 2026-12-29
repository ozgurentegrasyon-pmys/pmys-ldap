import base64
import os
from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired
from unittest import TestCase
from unittest.mock import patch

import entrypoint
import health


class DirectoryTests(TestCase):
    def test_ldif_preserves_turkish_characters(self):
        entry = entrypoint.ldif_entry("dc=example,dc=org", [("o", "Özgür Entegrasyon")])
        fields = {}
        for line in entry.strip().splitlines():
            key, encoded = line.split(":: ", 1)
            fields[key] = base64.b64decode(encoded).decode()
        self.assertEqual(fields, {"dn": "dc=example,dc=org", "o": "Özgür Entegrasyon"})
        self.assertTrue(entry.endswith("\n\n"))

    def test_health_check_returns_search_status_and_removes_password_file(self):
        def search(command, **options):
            path = Path(command[command.index("-y") + 1])
            self.assertEqual(path.read_text(), "sample-value")
            self.assertNotIn("sample-value", command)
            self.assertEqual(path.stat().st_mode & 0o077, 0)
            return CompletedProcess(command, 32)

        with (
            patch.dict(os.environ, LDAP_PASSWORD="sample-value"),
            patch.object(health.subprocess, "run", side_effect=search) as run,
        ):
            self.assertEqual(health.check(), 32)
        args = run.call_args.args[0]
        self.assertFalse(Path(args[args.index("-y") + 1]).exists())

    def test_timeout_removes_password_file(self):
        with patch.object(
            health.subprocess, "run", side_effect=TimeoutExpired("ldapsearch", 4)
        ) as run:
            with self.assertRaises(TimeoutExpired):
                health.check()
        args = run.call_args.args[0]
        self.assertFalse(Path(args[args.index("-y") + 1]).exists())
