"""
Module  : shell_session.py
Description : Abstraction de session shell (SSH ou sous-processus local).
              Utilisé par tous les modules de post-exploitation.
"""

import subprocess
import threading
import time
from typing import Tuple, Optional

try:
    import paramiko
    _PARAMIKO = True
except ImportError:
    _PARAMIKO = False


class ShellSession:
    """
    Encapsule une connexion SSH distante ou une exécution locale.
    Interface unique : exec(cmd) → (stdout, stderr)
    """

    def __init__(self):
        self._ssh: Optional["paramiko.SSHClient"] = None
        self._mode = "local"
        self.target   = "localhost"
        self.username = ""

    # ── Connexion SSH ──────────────────────────────────────────────────────
    def connect_ssh(
        self,
        host: str,
        username: str,
        password: str = "",
        key_path: str = "",
        port: int = 22,
        timeout: int = 10,
    ) -> bool:
        if not _PARAMIKO:
            raise ImportError("paramiko requis : pip install paramiko")

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            if key_path:
                client.connect(host, port=port, username=username,
                               key_filename=key_path, timeout=timeout)
            else:
                client.connect(host, port=port, username=username,
                               password=password, timeout=timeout)
            self._ssh    = client
            self._mode   = "ssh"
            self.target   = host
            self.username = username
            return True
        except Exception:
            return False

    def disconnect(self):
        if self._ssh:
            self._ssh.close()
            self._ssh  = None
            self._mode = "local"

    @property
    def connected(self) -> bool:
        return self._mode == "ssh" and self._ssh is not None

    # ── Exécution de commande ───────────────────────────────────────────────
    def exec(self, cmd: str, timeout: int = 30) -> Tuple[str, str]:
        """Exécute une commande. Retourne (stdout, stderr)."""
        if self._mode == "ssh" and self._ssh:
            return self._exec_ssh(cmd, timeout)
        return self._exec_local(cmd, timeout)

    def exec_background(self, cmd: str) -> None:
        """Lance une commande en arrière-plan (sans attendre la fin)."""
        threading.Thread(target=self.exec, args=(cmd, 120), daemon=True).start()

    def _exec_ssh(self, cmd: str, timeout: int) -> Tuple[str, str]:
        try:
            _, stdout, stderr = self._ssh.exec_command(cmd, timeout=timeout)
            out = stdout.read().decode("utf-8", errors="replace").strip()
            err = stderr.read().decode("utf-8", errors="replace").strip()
            return out, err
        except Exception as e:
            return "", str(e)

    @staticmethod
    def _exec_local(cmd: str, timeout: int) -> Tuple[str, str]:
        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True,
                text=True, timeout=timeout
            )
            return result.stdout.strip(), result.stderr.strip()
        except subprocess.TimeoutExpired:
            return "", "TIMEOUT"
        except Exception as e:
            return "", str(e)

    # ── Upload de fichier ────────────────────────────────────────────────────
    def upload(self, local_path: str, remote_path: str) -> bool:
        if not (self._mode == "ssh" and self._ssh):
            return False
        sftp = None
        try:
            sftp = self._ssh.open_sftp()
            sftp.put(local_path, remote_path)
            return True
        except Exception:
            return False
        finally:
            if sftp is not None:
                try: sftp.close()
                except Exception: pass

    def download(self, remote_path: str, local_path: str) -> bool:
        if not (self._mode == "ssh" and self._ssh):
            return False
        sftp = None
        try:
            sftp = self._ssh.open_sftp()
            sftp.get(remote_path, local_path)
            return True
        except Exception:
            return False
        finally:
            if sftp is not None:
                try: sftp.close()
                except Exception: pass

    def __repr__(self):
        if self.connected:
            return f"<ShellSession SSH {self.username}@{self.target}>"
        return "<ShellSession local>"
