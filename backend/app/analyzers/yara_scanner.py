"""
YARA rule scanner for malware detection.

Supports:
  - Built-in default rules (shipped in yara_rules/)
  - External / community rule directories (YARA_EXTERNAL_DIRS env var or
    ``community_rules/`` sub-folder inside the main rules dir)
  - A helper CLI to fetch well-known community rule-sets
    (Signature-Base, MalwareBazaar, YARA-Rules, etc.)
"""
import logging
import os
from typing import List, Dict, Any
from pathlib import Path

from app.config import settings

logger = logging.getLogger(__name__)

# Directory where community / external rule repos are cloned.
_DEFAULT_COMMUNITY_DIR = settings.YARA_RULES_DIR / "community_rules"


class YARAScanner:
    """File scanning with YARA rules"""

    def __init__(self, extra_rule_dirs: List[Path] | None = None):
        self.rules_dir = settings.YARA_RULES_DIR
        self.rules_dir.mkdir(exist_ok=True)
        self.compiled_rules = None

        # Collect additional rule directories
        self._extra_dirs: List[Path] = list(extra_rule_dirs or [])
        # Always include the community sub-directory if it exists
        if _DEFAULT_COMMUNITY_DIR.is_dir():
            self._extra_dirs.append(_DEFAULT_COMMUNITY_DIR)
        # Honour YARA_EXTERNAL_DIRS env-var (colon-separated paths)
        env_dirs = os.getenv("YARA_EXTERNAL_DIRS", "")
        if env_dirs:
            for d in env_dirs.split(":"):
                p = Path(d.strip())
                if p.is_dir():
                    self._extra_dirs.append(p)

        self._load_rules()

    # ------------------------------------------------------------------ #
    # Rule loading
    # ------------------------------------------------------------------ #

    def _load_rules(self):
        """Load and compile YARA rules from all configured directories."""
        try:
            import yara
        except ImportError:
            logger.warning("yara-python not installed. YARA scanning will be disabled.")
            self.compiled_rules = None
            return

        try:
            filepaths: Dict[str, str] = {}

            # 1. Built-in rules
            self._collect_rules_from(self.rules_dir, filepaths, recurse=False)

            # 2. External / community directories (recursive)
            for extra in self._extra_dirs:
                self._collect_rules_from(extra, filepaths, recurse=True)

            # 3. Create defaults if nothing was found
            if not filepaths:
                default_files = self._create_default_rules()
                for i, path in enumerate(default_files):
                    filepaths[f"default_{i}"] = path

            if filepaths:
                self.compiled_rules = yara.compile(filepaths=filepaths)
                logger.info(
                    "YARA scanner ready — %d rule file(s) compiled", len(filepaths)
                )
            else:
                self.compiled_rules = None
        except Exception as e:
            logger.warning(f"Failed to compile YARA rules: {e}")
            self.compiled_rules = None

    @staticmethod
    def _collect_rules_from(
        directory: Path, filepaths: Dict[str, str], *, recurse: bool
    ) -> None:
        """Walk *directory* and add ``*.yar`` / ``*.yara`` files to *filepaths*."""
        if not directory.is_dir():
            return
        pattern = "**/*.yar*" if recurse else "*.yar*"
        for rule_file in sorted(directory.glob(pattern)):
            if rule_file.is_file() and rule_file.suffix.lower() in (".yar", ".yara"):
                key = f"rule_{rule_file.stem}_{hash(str(rule_file)) % 100000}"
                filepaths[key] = str(rule_file)

    def reload_rules(self) -> int:
        """Re-scan directories and recompile.  Returns count of rule files."""
        old = self.compiled_rules
        self._load_rules()
        if self.compiled_rules is old:
            return 0
        # rough count
        return sum(
            1
            for d in [self.rules_dir] + self._extra_dirs
            if d.is_dir()
            for _ in d.rglob("*.yar*")
        )
    
    def _create_default_rules(self) -> List[str]:
        """Creates default YARA rules"""
        default_rules = []
        ps_rule = self.rules_dir / "suspicious_powershell.yar"
        if not ps_rule.exists():
            ps_rule.write_text("""
rule SuspiciousPowerShell {
    strings:
        $ps1 = "Invoke-Expression" ascii
        $ps2 = "IEX" ascii
        $ps3 = "DownloadString" ascii
        $ps4 = "Net.WebClient" ascii
    condition:
        2 of them
}
""")
            default_rules.append(str(ps_rule))
        
        encoded_rule = self.rules_dir / "encoded_payloads.yar"
        if not encoded_rule.exists():
            encoded_rule.write_text("""
rule EncodedPayload {
    strings:
        $base64 = /[A-Za-z0-9+/]{40,}={0,2}/ ascii
        $hex = /(?:[0-9A-Fa-f]{2}){20,}/ ascii
    condition:
        any of them
}
""")
            default_rules.append(str(encoded_rule))
        
        obf_rule = self.rules_dir / "obfuscation.yar"
        if not obf_rule.exists():
            obf_rule.write_text("""
rule Obfuscation {
    strings:
        $eval = "eval(" ascii
        $unescape = "unescape(" ascii
        $fromcharcode = "fromCharCode" ascii
    condition:
        2 of them
}
""")
            default_rules.append(str(obf_rule))
        
        return default_rules
    
    def scan(self, file_path: str) -> Dict[str, Any]:
        """Scans file with YARA rules"""
        result = {"yara_hits": [], "matched_rules": [], "total_matches": 0}
        if not self.compiled_rules:
            return result
        
        try:
            import yara
            matches = self.compiled_rules.match(file_path)
            for match in matches:
                rule_name = match.rule
                matched_strings = [str(m) for m in match.strings]
                result["yara_hits"].append({
                    "rule": rule_name,
                    "matched_strings": matched_strings[:5],
                    "strings_count": len(matched_strings),
                    "tags": match.tags if hasattr(match, 'tags') else []
                })
                result["matched_rules"].append(rule_name)
                result["total_matches"] += 1
        except Exception as e:
            logger.warning(f"YARA scan error: {str(e)}")
            result["error"] = str(e)
        
        return result


# ── CLI helper: fetch community rule-sets ────────────────────────────────

# Well-known community YARA rule repositories.
COMMUNITY_REPOS = {
    "signature-base": {
        "url": "https://github.com/Neo23x0/signature-base.git",
        "description": "Florian Roth's Signature Base (high quality, curated)",
        "subdir": "yara",
    },
    "yara-rules": {
        "url": "https://github.com/Yara-Rules/rules.git",
        "description": "Community YARA rules collection",
        "subdir": ".",
    },
    "malwarebazaar": {
        "url": "https://github.com/abuse-ch/malwarebazaar-yara.git",
        "description": "abuse.ch MalwareBazaar YARA rules",
        "subdir": ".",
    },
    "reversinglabs": {
        "url": "https://github.com/reversinglabs/reversinglabs-yara-rules.git",
        "description": "ReversingLabs YARA rules",
        "subdir": "yara",
    },
}


def fetch_community_rules(
    repo_names: List[str] | None = None,
    target_dir: Path | None = None,
) -> Dict[str, str]:
    """Clone / pull community YARA rule repos into *target_dir*.

    Parameters
    ----------
    repo_names : list[str] | None
        Which repos to fetch (keys from ``COMMUNITY_REPOS``).
        ``None`` means *all*.
    target_dir : Path | None
        Where to clone.  Defaults to ``yara_rules/community_rules/``.

    Returns
    -------
    dict  mapping repo-name → status string ("cloned" | "updated" | error msg)
    """
    import subprocess

    target_dir = target_dir or _DEFAULT_COMMUNITY_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    repos = repo_names or list(COMMUNITY_REPOS.keys())
    results: Dict[str, str] = {}

    for name in repos:
        meta = COMMUNITY_REPOS.get(name)
        if not meta:
            results[name] = f"unknown repo '{name}'"
            continue

        repo_dir = target_dir / name
        try:
            if (repo_dir / ".git").is_dir():
                # pull
                subprocess.run(
                    ["git", "-C", str(repo_dir), "pull", "--ff-only", "-q"],
                    check=True,
                    capture_output=True,
                    timeout=120,
                )
                results[name] = "updated"
            else:
                subprocess.run(
                    [
                        "git",
                        "clone",
                        "--depth=1",
                        "-q",
                        meta["url"],
                        str(repo_dir),
                    ],
                    check=True,
                    capture_output=True,
                    timeout=300,
                )
                results[name] = "cloned"
            logger.info("Community YARA repo '%s': %s", name, results[name])
        except subprocess.CalledProcessError as exc:
            msg = exc.stderr.decode(errors="replace").strip() if exc.stderr else str(exc)
            results[name] = f"error: {msg}"
            logger.warning("Failed to fetch '%s': %s", name, msg)
        except FileNotFoundError:
            results[name] = "error: git not found on PATH"
            logger.error("git executable not found — cannot fetch community rules")
            break
        except Exception as exc:
            results[name] = f"error: {exc}"
            logger.warning("Unexpected error fetching '%s': %s", name, exc)

    return results


if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    names = sys.argv[1:] or None
    print("Fetching community YARA rules …")
    status = fetch_community_rules(repo_names=names)
    for repo, st in status.items():
        print(f"  {repo}: {st}")
    print("Done. Re-initialise YARAScanner to load the new rules.")
