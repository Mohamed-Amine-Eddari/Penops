"""
Module: hashcracker.py
Description: Moteur de crack hors-ligne multi-coeurs (dictionnaire + mangling).

REFACTOR v2:
  - Multiprocessing (ProcessPoolExecutor) pour contourner le GIL.
  - Batch-processing : lookup O(1) sur un Set de hashs cibles.
  - Support NTLM (MD4/UTF-16LE), salts, et règles de mangling.
  - API rétro-compatible : .crack() accepte soit un str, soit List[str].
  - Fix : NTLM non confondu avec MD5 (longueur identique — override explicite).
"""

import os
import sys
import time
import hashlib
import multiprocessing
from concurrent.futures import ProcessPoolExecutor, as_completed
from typing import List, Set, Dict, Tuple, Optional, Generator, Union

try:
    from tool_style import ToolStyle
except ImportError:
    class ToolStyle:  # Fallback minimal
        def notify_info(self, m): print(f"[*] {m}")
        def notify_success(self, m): print(f"[+] {m}")
        def notify_warning(self, m): print(f"[!] {m}")
        def notify_error(self, m): print(f"[-] {m}")


# ─────────────────────────────────────────────────────────────
# WORKER (niveau module pour la sérialisation multiprocessing)
# ─────────────────────────────────────────────────────────────

def _mangle(word: str) -> Generator[str, None, None]:
    """Règles de mutation simples — à étendre selon besoin."""
    yield word
    yield word.capitalize()
    yield word.upper()
    yield word + "1"
    yield word + "123"
    yield word + "!"
    yield word + "2024"


def _crack_worker(batch: List[str], targets: Set[str], algo: str,
                  salt: Optional[bytes], mangling: bool) -> List[Tuple[str, str]]:
    """
    Exécuté dans chaque process : calcule les hashs du batch et
    retourne les collisions trouvées.
    """
    found: List[Tuple[str, str]] = []
    is_ntlm = (algo == "ntlm")

    for base in batch:
        candidates = _mangle(base) if mangling else [base]

        for word in candidates:
            try:
                encoded = word.encode("utf-16le") if is_ntlm else word.encode("utf-8")
            except UnicodeEncodeError:
                continue

            # Variantes avec/sans sel
            payloads = [encoded + salt, salt + encoded] if salt else [encoded]

            for payload in payloads:
                algo_name = "md4" if is_ntlm else algo
                try:
                    h = hashlib.new(algo_name, payload).hexdigest()
                except ValueError:
                    # Algo non supporté par l'OpenSSL système (ex: MD4 sur récents)
                    return found

                if h in targets:
                    found.append((h, word))
    return found


# ─────────────────────────────────────────────────────────────
# CLASSE PRINCIPALE
# ─────────────────────────────────────────────────────────────

class HashCracker:
    """Cassage de hashs par dictionnaire, multi-coeurs, avec mangling optionnel."""

    def __init__(self, batch_size: int = 50_000) -> None:
        self.style = ToolStyle()
        self.cpu_cores = max(1, multiprocessing.cpu_count() - 1)  # 1 core libre pour l'OS
        self.batch_size = batch_size

    # ─────────────────────────────────────────────
    # HEURISTIQUE DE TYPE
    # ─────────────────────────────────────────────

    @staticmethod
    def identify_hash_type(hash_str: str) -> str:
        """
        Devine l'algorithme par longueur hex.
        ⚠ NTLM = 32 chars comme MD5 → override manuel nécessaire.
        """
        lengths = {32: "md5", 40: "sha1", 56: "sha224",
                   64: "sha256", 96: "sha384", 128: "sha512"}
        return lengths.get(len(hash_str), "unknown")

    # ─────────────────────────────────────────────
    # LECTURE BATCH
    # ─────────────────────────────────────────────

    def _read_batches(self, path: str) -> Generator[List[str], None, None]:
        """Lit la wordlist par blocs (économie RAM sur rockyou.txt et cie)."""
        batch: List[str] = []
        # latin-1 évite les crashs sur octets invalides (standard pentest)
        with open(path, "r", encoding="latin-1") as f:
            for line in f:
                w = line.strip()
                if w:
                    batch.append(w)
                if len(batch) >= self.batch_size:
                    yield batch
                    batch = []
            if batch:
                yield batch

    # ─────────────────────────────────────────────
    # API PUBLIQUE (rétro-compatible)
    # ─────────────────────────────────────────────

    def crack(self,
              targets: Union[str, List[str]],
              wordlist_path: str,
              algorithm: str = "auto",
              salt: Optional[str] = None,
              use_mangling: bool = False) -> Dict[str, str]:
        """
        Lance l'attaque par dictionnaire.

        Args:
            targets       : Un hash unique (str) ou une liste de hashs (List[str]).
            wordlist_path : Chemin vers le dictionnaire.
            algorithm     : 'auto', 'md5', 'sha1', 'sha256', 'sha512', 'ntlm', ...
            salt          : Chaîne de sel optionnelle (testée en prefix et suffix).
            use_mangling  : Active les règles de mutation (capitalize, +1, +123, ...).

        Returns:
            Dict {hash: cleartext} des condensats cassés.
        """
        # Normalisation de l'input : str ou List[str] → Set[str]
        if isinstance(targets, str):
            targets = [targets]
        target_set: Set[str] = {h.lower().strip() for h in targets if h.strip()}

        if not target_set:
            self.style.notify_error("Aucune cible fournie.")
            return {}

        if not os.path.exists(wordlist_path):
            self.style.notify_error(f"Wordlist introuvable : {wordlist_path}")
            return {}

        # Résolution de l'algo
        sample = next(iter(target_set))
        algo = self.identify_hash_type(sample) if algorithm == "auto" else algorithm.lower()
        if algo == "unknown":
            self.style.notify_error(
                "Algorithme indétectable. Forcez-le avec algorithm='md5'/'sha1'/'ntlm'/..."
            )
            return {}

        salt_bytes = salt.encode("utf-8") if salt else None
        cracked: Dict[str, str] = {}

        self.style.notify_info(f"Cibles    : {len(target_set)}")
        self.style.notify_info(f"Algorithme: {algo.upper()}")
        self.style.notify_info(f"Workers   : {self.cpu_cores}")
        self.style.notify_info(f"Mangling  : {'ON' if use_mangling else 'OFF'}")
        self.style.notify_info("Démarrage de l'attaque...")

        start = time.time()
        words_tested = 0

        try:
            with ProcessPoolExecutor(max_workers=self.cpu_cores) as executor:
                futures = [
                    executor.submit(_crack_worker, batch, target_set, algo, salt_bytes, use_mangling)
                    for batch in self._read_batches(wordlist_path)
                ]

                for future in as_completed(futures):
                    words_tested += self.batch_size  # Approximation

                    for h, cleartext in future.result():
                        if h in target_set:
                            sys.stdout.write("\n")
                            duration = time.time() - start
                            self.style.notify_success(
                                f"COLLISION en {duration:.2f}s  |  {h}  →  '{cleartext}'"
                            )
                            cracked[h] = cleartext
                            target_set.discard(h)

                    # Feedback live
                    elapsed = time.time() - start
                    speed = int(words_tested / elapsed) if elapsed > 0 else 0
                    sys.stdout.write(
                        f"\r[*] ~{words_tested:,} testés | {speed:,} H/s | restants: {len(target_set)} "
                    )
                    sys.stdout.flush()

                    if not target_set:
                        executor.shutdown(wait=False, cancel_futures=True)
                        break

            sys.stdout.write("\n")

            if target_set:
                self.style.notify_warning(f"{len(target_set)} hash(s) non trouvé(s).")
            else:
                self.style.notify_success("Tous les condensats ont été cassés.")

        except KeyboardInterrupt:
            sys.stdout.write("\n")
            self.style.notify_warning("Interruption utilisateur.")
        except Exception as e:
            self.style.notify_error(f"Erreur critique : {e}")

        return cracked


# ─────────────────────────────────────────────────────────────
# DÉMO
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    cracker = HashCracker()
    # md5("password") et md5("admin123")
    demo_targets = [
        "5f4dcc3b5aa765d61d8327deb882cf99",
        "0192023a7bbd73250516f069df18b500",
    ]
    with open("demo_wordlist.txt", "w") as f:
        f.write("admin\nroot\npassword\nqwerty\n")

    cracker.crack(demo_targets, "demo_wordlist.txt",
                  algorithm="md5", use_mangling=True)

    os.remove("demo_wordlist.txt")
