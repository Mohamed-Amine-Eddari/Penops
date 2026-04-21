"""
Module: cve_scan.py  — v3
"""
import re
from typing import List, Dict, Optional, Tuple
from tool_style import ToolStyle
from port_scanner import PortScanner
from cve_search import CVESearcher

PRODUCT_ALIASES = {
    "vsftpd": "vsftpd", "proftpd": "proftpd", "wu-ftpd": "wu-ftpd",
    "pure-ftpd": "pure-ftpd", "openssh": "openssh", "openssh_": "openssh",
    "apache": "apache http server", "nginx": "nginx", "lighttpd": "lighttpd",
    "iis": "microsoft iis", "postfix": "postfix", "sendmail": "sendmail",
    "exim": "exim", "dovecot": "dovecot", "mysql": "mysql",
    "mariadb": "mariadb", "postgresql": "postgresql", "mongodb": "mongodb",
    "samba": "samba", "bind": "bind", "named": "bind", "tomcat": "apache tomcat",
    "php": "php", "jboss": "jboss", "apache-coyote": "apache tomcat",
}
SKIP_TERMS = {
    "unknown", "login", "shell", "domain", "sunrpc", "netbios-ssn",
    "microsoft-ds", "http", "https", "ftp", "ssh", "telnet", "smtp",
    "pop3", "imap", "exec", "-", "", "esmtp", "where", "are",
}
_RE_HTTP_STATUS = re.compile(r"^HTTP/\d\.\d\s+\d{3}", re.IGNORECASE)
_RE_HTTP_SERVER = re.compile(r"Server:\s*([^\r\n]+)", re.IGNORECASE)
_RE_PROD_VER    = re.compile(
    r"([A-Za-z][A-Za-z0-9_\-]{2,})\s*[/_\-]?\s*v?([\d]+(?:[.\-][\d\w]+)*)",
    re.IGNORECASE,
)
_RE_ASCII = re.compile(r"[ -~]")


class VulnScanner:
    def __init__(self):
        self.style = ToolStyle()
        self.port_scanner = PortScanner()
        self.cve_searcher = CVESearcher()

    @staticmethod
    def _is_garbage(s):
        if not s or len(s.strip()) < 4:
            return True
        return len(_RE_ASCII.findall(s)) / len(s) < 0.5

    @staticmethod
    def _normalize(name):
        lower = name.lower().rstrip("_-/")
        if lower in PRODUCT_ALIASES:
            return PRODUCT_ALIASES[lower]
        for key, val in PRODUCT_ALIASES.items():
            if lower.startswith(key):
                return val
        return name

    def _http_server_term(self, banner):
        m = _RE_HTTP_SERVER.search(banner)
        if not m:
            return None
        srv = re.sub(r"\([^)]*\)", "", m.group(1)).strip()
        vm = _RE_PROD_VER.search(srv)
        if vm:
            prod = self._normalize(vm.group(1))
            ver_parts = vm.group(2).split(".")[:2]
            return prod + " " + ".".join(ver_parts)
        return None

    def _build_search_term(self, port_info):
        banner  = (port_info.get("banner")  or "").strip()
        version = (port_info.get("version") or "").strip()
        service = (port_info.get("service") or "unknown").strip().lower()

        if self._is_garbage(version) and self._is_garbage(banner):
            return None, "banniere non-ASCII : " + repr((version or banner)[:25])
        if version and self._is_garbage(version):
            version = ""

        if _RE_HTTP_STATUS.match(version) or _RE_HTTP_STATUS.match(banner):
            term = self._http_server_term(banner) or self._http_server_term(version)
            if term:
                return term, None
            return None, "HTTP sans header Server identifiable"

        if "?" in version or "!" in version or len(version.split()) > 5:
            return None, "banniere non exploitable : " + repr(version[:40])

        version_lower = version.lower()
        # Version déjà significative → on la traite directement (case 5)
        # On ne skip que si la version ELLE-MÊME est générique/vide
        if version_lower in SKIP_TERMS or not version:
            # La version n'a rien d'utile : tente extraction depuis la bannière brute
            if not self._is_garbage(banner):
                bm = _RE_PROD_VER.search(banner)
                if bm:
                    prod = self._normalize(bm.group(1))
                    ver_short = ".".join(bm.group(2).split(".")[:2])
                    t = (prod + " " + ver_short).strip()
                    if prod.lower() not in SKIP_TERMS and len(t) >= 4:
                        return t, None
            return None, "service generique " + service + " sans version identifiable"

        parts = version.split()
        prod_norm = self._normalize(parts[0])
        if len(parts) >= 2:
            raw = re.sub(r"[a-z]+\d*$", "", parts[1], flags=re.IGNORECASE)
            nums = re.findall(r"\d+", raw)[:3]
            ver_clean = ".".join(nums)
            term = (prod_norm + " " + ver_clean).strip() if ver_clean else prod_norm
        else:
            term = prod_norm

        if len(term) < 4 or term.replace(".", "").isdigit():
            return None, "terme trop court : " + repr(term)

        return term, None

    @staticmethod
    def _filter_relevant(cves, search_term):
        prod = search_term.split()[0].lower()
        variants = {prod}
        for key, val in PRODUCT_ALIASES.items():
            if key == prod or val.split()[0] == prod:
                variants.add(key)
                variants.update(val.lower().split())
        return [c for c in cves if any(v in (c.get("summary") or "").lower() for v in variants)]

    @staticmethod
    def _sort_by_cvss(cves):
        def score(c):
            try: return float(c.get("cvss") or 0)
            except (TypeError, ValueError): return 0.0
        return sorted(cves, key=score, reverse=True)

    def analyze_target(self, target, port_range=range(1, 1025)):
        self.style.print_section("ANALYSE DE VULNERABILITES : " + target)
        self.style.notify_info("Etape 1/2 - Scan de ports + banner grabbing...")
        open_ports = self.port_scanner.scan(target, port_range)
        if not open_ports:
            self.style.notify_warning("Aucun port ouvert.")
            return []
        self.style.notify_success("Scan termine - " + str(len(open_ports)) + " port(s) ouvert(s).")
        self.style.notify_info("Etape 2/2 : Recherche NVD NIST...")
        report = []
        for port_info in open_ports:
            port = port_info["port"]
            term, reason = self._build_search_term(port_info)
            if not term:
                self.style.notify_info("   [!] Port " + str(port) + " : " + str(reason))
                report.append(dict(list(port_info.items()) + [("search_term", None), ("skip_reason", reason), ("cves", [])]))
                continue
            self.style.notify_info("   [*] Port " + str(port) + " - NVD : " + repr(term) + "...")
            raw = self.cve_searcher.search_by_product(term, limit=10)
            filtered = self._filter_relevant(raw, term)
            sorted_cves = self._sort_by_cvss(filtered)
            if raw and not filtered:
                self.style.notify_warning("   Port " + str(port) + " : " + str(len(raw)) + " resultats NVD non pertinents pour " + repr(term))
            report.append(dict(list(port_info.items()) + [("search_term", term), ("skip_reason", None), ("cves", sorted_cves)]))
        return report

    def display_report(self, report):
        self.style.print_section("RAPPORT D'ANALYSE DE VULNERABILITES (NVD v2)")
        if not report:
            self.style.notify_info("Aucune donnee.")
            return
        total = sum(len(r["cves"]) for r in report)
        crit = sum(1 for r in report for c in r.get("cves", []) if _safe_float(c.get("cvss")) >= 9.0)
        high = sum(1 for r in report for c in r.get("cves", []) if 7.0 <= _safe_float(c.get("cvss")) < 9.0)
        self.style.print_table(
            ["Metrique", "Valeur"],
            [("Ports analyses", len(report)),
             ("Ports avec CVEs", sum(1 for r in report if r.get("cves"))),
             ("CVE pertinentes", total),
             ("CRITIQUES (>=9.0)", crit),
             ("ELEVEES (7.0-8.9)", high)],
            "Synthese"
        )
        for item in report:
            port = item["port"]
            service = (item.get("version") or item.get("service") or "?")[:80]
            term = item.get("search_term")
            reason = item.get("skip_reason")
            cves = item.get("cves", [])
            print("\n[PORT " + str(port) + "] " + service)
            if term:
                print("   Terme NVD : '" + term + "'")
            elif reason:
                print("   Ignore   : " + str(reason))
            if not cves:
                if term:
                    self.style.notify_success("   R.A.S : Aucune CVE pertinente.")
                else:
                    self.style.notify_info("   Service non analyse.")
                continue
            for cve in cves[:5]:
                cve_id = cve.get("id", "N/A")
                cvss   = cve.get("cvss", "N/A")
                score  = _safe_float(cvss)
                pub    = (cve.get("Published") or "?")[:10]
                desc   = (cve.get("summary") or "")[:100].replace("\n", " ")
                if score >= 9.0:
                    tag, fn = "CRITIQUE", self.style.notify_error
                elif score >= 7.0:
                    tag, fn = "ELEVEE  ", self.style.notify_warning
                elif score >= 4.0:
                    tag, fn = "MOYENNE ", self.style.notify_info
                else:
                    tag, fn = "FAIBLE  ", self.style.notify_success
                fn("[" + tag + "] " + cve_id + " | CVSS: " + str(cvss) + " | " + pub + " | " + desc + "...")
            if len(cves) > 5:
                self.style.notify_info("   ... +" + str(len(cves)-5) + " autre(s)")
        print()


def _safe_float(v):
    try: return float(v)
    except (TypeError, ValueError): return 0.0


if __name__ == "__main__":
    try:
        scanner = VulnScanner()
        target = input("IP/Domaine cible : ").strip()
        if target:
            report = scanner.analyze_target(target)
            scanner.display_report(report)
    except KeyboardInterrupt:
        print("\n[!] Interrompu.")
