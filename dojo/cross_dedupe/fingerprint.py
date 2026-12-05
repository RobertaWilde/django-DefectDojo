"""
Stable, explainable fingerprints for cross-scan finding identity.

A fingerprint answers one question: *are two findings reported by different
scans the same underlying vulnerability?* It is a versioned SHA-256 hash of a
small, ordered set of **identity** components:

* ``title``    -- normalized vulnerability title
* ``cwe``      -- normalized CWE number (``cwe-89``), when known
* ``location`` -- normalized stable location signature (file path, endpoint or
                  component); line numbers and other volatile locators are
                  deliberately excluded
* ``scope``    -- optional isolation scope (e.g. ``product:42``); ``global``
                  when no product context is supplied

Attributes that legitimately evolve between scans -- severity, status, scanner
brand, line numbers, timestamps -- are **not** part of the identity. They are
carried as scan observations and resolved by the merge engine
(:mod:`dojo.cross_dedupe.engine`).

Stability guarantees:

* the same logical identity always produces the same ``key`` on any machine and
  across process restarts (no randomness, no ``hash()`` salt);
* normalization is deterministic (Unicode NFKC + case folding + punctuation
  stripping + whitespace collapsing);
* the algorithm version is part of the hashed pre-image, so changing the
  component set yields a new explicitly-versioned fingerprint instead of a
  silent identity change;
* every result keeps the exact ``canonical`` pre-image and the component
  breakdown, so a fingerprint can be explained and recomputed.

The module is intentionally stdlib-only so the hot dedup path can be exercised
without Django or the database.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

#: Bump whenever the identity component set or normalization rules change in a
#: way that changes fingerprints. The version is included in the hash pre-image.
FINGERPRINT_ALGORITHM_VERSION = "dd-cross-scan-fp-v1"

_WHITESPACE_RE = re.compile(r"\s+", re.UNICODE)
# Everything that is not a Unicode word character becomes a separator. This
# strips punctuation/quotes/brackets while keeping letters (incl. CJK),
# digits and underscores.
_NON_WORD_RE = re.compile(r"[^\w]+", re.UNICODE)
_SEPARATOR_RUN_RE = re.compile(r"[/\\]+")
_CWE_NUMBER_RE = re.compile(r"(\d+)")
_DEFAULT_PORTS = {"http": "80", "https": "443"}


@lru_cache(maxsize=8192)
def _normalize_text_cached(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).casefold()
    text = _NON_WORD_RE.sub(" ", text)
    return _WHITESPACE_RE.sub(" ", text).strip()


def normalize_text(value: Any) -> str:
    """
    Normalize free text for identity comparison.

    ``None``/non-string values are stringified. The result is NFKC-normalized,
    case-folded, stripped of punctuation (turned into spaces) and has collapsed
    whitespace. Deterministic and locale-independent.
    """
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    return _normalize_text_cached(text)


def normalize_cwe(value: Any) -> str:
    """
    Return a stable ``cwe-<number>`` token or ``""`` when no CWE is given.

    Accepts integers (``89``), strings (``"CWE-089"``, ``"cwe 79"``) and
    zero/empty sentinels (DefectDojo stores ``cwe=0`` for "unknown").
    """
    if value is None:
        return ""
    if isinstance(value, bool):
        return ""
    if isinstance(value, (int, float)):
        number = int(value)
    else:
        return _normalize_cwe_text(str(value))
    if number <= 0:
        return ""
    return f"cwe-{number}"


@lru_cache(maxsize=4096)
def _normalize_cwe_text(text: str) -> str:
    match = _CWE_NUMBER_RE.search(text)
    if not match:
        return ""
    number = int(match.group(1))
    return f"cwe-{number}" if number > 0 else ""


def normalize_scope(value: Any) -> str:
    """
    Normalize an isolation scope token (e.g. ``product:42``).

    Unlike free-text normalization, the colon separator and digits are kept so
    the stored scope remains human-readable and usable as a query value.
    """
    if value is None:
        return "global"
    text = unicodedata.normalize("NFKC", str(value)).strip().casefold()
    text = _WHITESPACE_RE.sub("", text)
    return text or "global"


@lru_cache(maxsize=8192)
def _normalize_path_cached(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).casefold()
    text = text.replace("\\", "/")
    text = _SEPARATOR_RUN_RE.sub("/", text)
    # Drop leading "./" segments and a trailing slash.
    while text.startswith("./"):
        text = text[2:]
    return text.rstrip("/").strip()


def normalize_path(value: Any) -> str:
    """Normalize a file path while keeping path separators and the extension."""
    if value is None:
        return ""
    return _normalize_path_cached(str(value))


def normalize_endpoint(
    *,
    protocol: Any = None,
    host: Any = None,
    port: Any = None,
    path: Any = None,
    endpoint: Any = None,
) -> str:
    """
    Build a stable endpoint signature (``scheme://host[:port]/path``).

    Accepts either structured parts or a pre-built endpoint string. Default
    ports for http/https are omitted and the host is lower-cased.
    """
    if endpoint is not None and not protocol and not host:
        raw = unicodedata.normalize("NFKC", str(endpoint)).strip()
        if not raw:
            return ""
        if "://" not in raw:
            raw = "//" + raw
        # Split scheme and authority/path without pulling in urlparse's
        # platform-dependent behaviour.
        scheme, _, rest = raw.partition("://")
        authority, _, path_part = rest.partition("/")
        host_part, _, port_part = authority.partition(":")
        protocol_norm = normalize_text(scheme) or "http"
        host_norm = host_part.casefold().strip()
        port_norm = port_part.strip()
        if port_norm and _DEFAULT_PORTS.get(protocol_norm) == port_norm:
            port_norm = ""
        path_norm = normalize_path(path_part) if path_part else ""
    else:
        protocol_norm = normalize_text(protocol)
        host_norm = str(host or "").casefold().strip()
        port_norm = str(port or "").strip()
        if port_norm and _DEFAULT_PORTS.get(protocol_norm) == port_norm:
            port_norm = ""
        path_norm = normalize_path(path)

    if not host_norm and not path_norm:
        return ""
    signature = protocol_norm
    if host_norm:
        signature += f"://{host_norm}"
        if port_norm:
            signature += f":{port_norm}"
    if path_norm:
        signature += f"/{path_norm}"
    return signature


def normalize_component(name: Any, version: Any = None) -> str:
    """Normalize a software component identity as ``name@version``."""
    name_norm = normalize_text(name)
    if not name_norm:
        return ""
    version_norm = normalize_text(version)
    return f"component:{name_norm}@{version_norm}" if version_norm else f"component:{name_norm}"


def build_location_signature(
    *,
    file_path: Any = None,
    endpoint: Any = None,
    protocol: Any = None,
    host: Any = None,
    port: Any = None,
    path: Any = None,
    component_name: Any = None,
    component_version: Any = None,
) -> str:
    """
    Combine all stable locators into one deterministic location token.

    The individual locator kinds are joined in a fixed order so the result is
    independent of the order callers pass them. Line numbers are intentionally
    not accepted here: they drift between scans and must not split an identity.
    """
    parts: list[str] = []
    file_signature = normalize_path(file_path)
    if file_signature:
        parts.append(f"file:{file_signature}")
    endpoint_signature = normalize_endpoint(
        endpoint=endpoint,
        protocol=protocol,
        host=host,
        port=port,
        path=path,
    )
    if endpoint_signature:
        parts.append(f"endpoint:{endpoint_signature}")
    component_signature = normalize_component(component_name, component_version)
    if component_signature:
        parts.append(component_signature)
    return "|".join(parts)


@dataclass(frozen=True)
class FingerprintResult:

    """
    The outcome of fingerprint construction.

    ``key`` is the stable 64-char SHA-256 hex digest (empty string when the
    identity has no usable components -- such findings must never be clustered
    with each other).
    """

    key: str
    canonical: str
    components: dict[str, str]
    version: str = FINGERPRINT_ALGORITHM_VERSION
    source: str = "computed"

    @property
    def is_empty(self) -> bool:
        return not self.key

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "canonical": self.canonical,
            "components": dict(self.components),
            "algorithm_version": self.version,
            "source": self.source,
            "is_empty": self.is_empty,
        }


def _hash_canonical(version: str, canonical: str) -> str:
    return hashlib.sha256(f"{version}\n{canonical}".encode()).hexdigest()


def compute_fingerprint(
    *,
    title: Any = None,
    cwe: Any = None,
    scope: Any = "global",
    file_path: Any = None,
    endpoint: Any = None,
    protocol: Any = None,
    host: Any = None,
    port: Any = None,
    path: Any = None,
    component_name: Any = None,
    component_version: Any = None,
    explicit: Any = None,
    version: str = FINGERPRINT_ALGORITHM_VERSION,
) -> FingerprintResult:
    """
    Build the stable fingerprint for one finding identity.

    Parameters mirror the common identity fields of a DefectDojo ``Finding``.
    When ``explicit`` is a non-blank string it is used as the caller-supplied
    identity (e.g. a scanner-provided fingerprint); it is still hashed into
    the uniform key shape and its pre-image is retained for explanation.
    """
    scope_value = normalize_scope(scope)

    if explicit is not None and str(explicit).strip():
        explicit_value = str(explicit).strip()
        components = {"scope": scope_value, "explicit": explicit_value}
        canonical = "\n".join(f"{name}={value}" for name, value in components.items())
        return FingerprintResult(
            key=_hash_canonical(version, f"source=explicit\n{canonical}"),
            canonical=f"source=explicit\n{canonical}",
            components=components,
            version=version,
            source="explicit",
        )

    title_value = normalize_text(title)
    cwe_value = normalize_cwe(cwe)
    location_value = build_location_signature(
        file_path=file_path,
        endpoint=endpoint,
        protocol=protocol,
        host=host,
        port=port,
        path=path,
        component_name=component_name,
        component_version=component_version,
    )

    components: dict[str, str] = {
        "scope": scope_value,
        "title": title_value,
        "cwe": cwe_value,
        "location": location_value,
    }
    # Only non-empty identity components participate in the canonical string;
    # the ordered mapping itself is retained for explanation.
    canonical = "\n".join(f"{name}={value}" for name, value in components.items() if value)
    if not title_value and not cwe_value and not location_value:
        return FingerprintResult(
            key="",
            canonical="",
            components=components,
            version=version,
            source="computed",
        )
    return FingerprintResult(
        key=_hash_canonical(version, canonical),
        canonical=canonical,
        components=components,
        version=version,
        source="computed",
    )


def fingerprint_from_mapping(data: Mapping[str, Any], *, scope: Any = "global") -> FingerprintResult:
    """
    Convenience adapter for plain dicts / lightweight record objects.

    Accepts the common field aliases used by importers and benchmark records
    (``fingerprint``/``fingerprint_key`` as explicit override, ``cwe`` as int
    or string, ``file_path``/``filename``, ``component``/``component_name``).
    """
    def pick(*names: str) -> Any:
        for name in names:
            if isinstance(data, Mapping):
                if name in data and data[name] not in {None, ""}:
                    return data[name]
            elif hasattr(data, name):
                value = getattr(data, name)
                if value not in {None, ""}:
                    return value
        return None

    explicit = pick("fingerprint", "fingerprint_key", "fp", "identity_key")
    return compute_fingerprint(
        title=pick("title", "vulnerability", "name"),
        cwe=pick("cwe", "cwe_number", "cwe_id"),
        scope=pick("scope") or scope,
        file_path=pick("file_path", "filename", "file"),
        endpoint=pick("endpoint", "url"),
        protocol=pick("protocol", "scheme"),
        host=pick("host", "hostname"),
        port=pick("port"),
        path=pick("path", "endpoint_path"),
        component_name=pick("component_name", "component"),
        component_version=pick("component_version", "version"),
        explicit=explicit,
    )
