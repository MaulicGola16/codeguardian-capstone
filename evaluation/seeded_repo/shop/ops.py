"""Operational helpers used by the admin console."""

import os
import subprocess

from shop.settings import BACKUP_DIR


def ping_host(host):
    result = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)
    return result.returncode == 0


def backup_path(path):
    return os.system("tar czf " + BACKUP_DIR + "/backup.tgz " + path)
