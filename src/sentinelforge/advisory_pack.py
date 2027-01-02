"""Declarative, integrity-verified, updatable OSV/CVE advisory pack manager (offline-first).

Advisories are strictly declarative JSON data sealed with canonical SHA-256 and
optional HMAC-SHA256 authenticity verification. Local installs and rollbacks are
atomic (`os.replace`); optional external OSV sync requires explicit `--allow-external`
consent and sends only package coordinates (ecosystem, name, version), never code.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Literal, Self
from uuid import uuid4

from pydantic import AwareDatetime, Field, ValidationError, model_validator

from .contracts import Contract
from .local_source import LocalSourceError, _is_link, _load_local_data
from .rulepack import RuleSeverity

ADVISORY_SCHEMA_VERSION = "1.0"
DEFAULT_ADVISORY_DIR = Path(".sentinelforge/advisories")
MAX_ADVISORY_PACK_BYTES = 2 * 1024 * 1024
MAX_ADVISORIES_PER_PACK = 5000
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL_PREFIX = "https://api.osv.dev/v1/vulns/"
OSV_HTTP_TIMEOUT_SECONDS = 15

OsvEcosystem = Literal[
    "PyPI",
    "npm",
    "Go",
    "Maven",
    "NuGet",
    "Packagist",
    "RubyGems",
    "crates.io",
]

_PACK_FILENAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,120}\.json$")
_OSV_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")


class AdvisoryPackError(ValueError):
    """Stable error code for advisory pack verification, installation, sync, or rollback."""

    def __init__(self, code: str, http_status: int = 422) -> None:
        self.code = code
        self.http_status = http_status
        super().__init__(code)


class AdvisoryEntry(Contract):
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
    cve: str | None = Field(default=None, pattern=r"^CVE-[0-9]{4}-[0-9]{4,7}$")
    ecosystem: OsvEcosystem
    package: str = Field(min_length=1, max_length=200)
    introduced: str = Field(default="0", min_length=1, max_length=64)
    fixed: str | None = Field(default=None, min_length=1, max_length=64)
    last_affected: str | None = Field(default=None, min_length=1, max_length=64)
    severity: RuleSeverity
    summary: str = Field(min_length=5, max_length=300)
    remediation: str = Field(min_length=5, max_length=300)
    reference_url: str | None = Field(default=None, max_length=300)

    @model_validator(mode="after")
    def validate_bounds_and_url(self) -> Self:
        if self.fixed is None and self.last_affected is None:
            raise ValueError("advisory_missing_upper_bound")
        if self.reference_url is not None and not self.reference_url.startswith("https://"):
            raise ValueError("advisory_reference_url_invalid")
        return self


def compute_advisory_pack_sha256(payload: dict) -> str:
    """Compute canonical SHA-256 over immutable advisory pack identity and entries."""
    body = {
        "schema_version": payload["schema_version"],
        "pack_id": payload["pack_id"],
        "pack_version": payload["pack_version"],
        "source": payload["source"],
        "description": payload["description"],
        "advisories": payload["advisories"],
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def sign_advisory_digest(pack_sha256: str, secret_key: bytes) -> str:
    """Compute an HMAC-SHA256 authenticity tag over a canonical advisory pack digest."""
    return hmac.new(secret_key, pack_sha256.encode("ascii"), hashlib.sha256).hexdigest()


def seal_advisory_pack_payload(
    payload: dict,
    *,
    signing_key: bytes | None = None,
    key_id: str | None = None,
) -> dict:
    """Seal an advisory pack dict with verified canonical pack_sha256 and optional HMAC."""
    sealed = dict(payload)
    digest = compute_advisory_pack_sha256(sealed)
    sealed["pack_sha256"] = digest
    if signing_key is not None:
        sealed["signature_alg"] = "hmac-sha256"
        sealed["signature_key_id"] = key_id or "local-hmac-key"
        sealed["signature_hex"] = sign_advisory_digest(digest, signing_key)
    else:
        sealed.setdefault("signature_alg", "none")
        sealed.setdefault("signature_key_id", None)
        sealed.setdefault("signature_hex", None)
    AdvisoryPackManifest.model_validate(sealed)
    return sealed


class AdvisoryPackManifest(Contract):
    schema_version: Literal["1.0"] = ADVISORY_SCHEMA_VERSION
    pack_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{1,63}$")
    pack_version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?$")
    created_at: AwareDatetime
    source: str = Field(min_length=2, max_length=120)
    description: str = Field(min_length=5, max_length=300)
    advisories: list[AdvisoryEntry] = Field(min_length=1, max_length=MAX_ADVISORIES_PER_PACK)
    pack_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature_alg: Literal["none", "hmac-sha256"] = "none"
    signature_key_id: str | None = Field(default=None, max_length=64)
    signature_hex: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def verify_integrity_and_uniqueness(self) -> Self:
        keys = [(entry.id, entry.ecosystem, entry.package.lower()) for entry in self.advisories]
        if len(keys) != len(set(keys)):
            raise ValueError("advisory_duplicate_entry")
        if self.signature_alg == "none" and (
            self.signature_hex is not None or self.signature_key_id is not None
        ):
            raise ValueError("advisory_signature_mismatch")
        if self.signature_alg == "hmac-sha256" and (
            self.signature_hex is None or not self.signature_key_id
        ):
            raise ValueError("advisory_signature_missing")
        expected = compute_advisory_pack_sha256(self.model_dump(mode="json"))
        if self.pack_sha256 != expected:
            raise ValueError("advisory_sha256_mismatch")
        return self

    def advisories_by_ecosystem(self) -> dict[str, int]:
        counts = Counter(entry.ecosystem for entry in self.advisories)
        return dict(sorted(counts.items()))


class AdvisoryPackStatus(Contract):
    schema_version: Literal["1.0"] = "1.0"
    report_type: Literal["advisory_pack_status"] = "advisory_pack_status"
    active_source: Literal["builtin", "installed"]
    pack_id: str
    pack_version: str
    pack_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    source: str
    signature_alg: Literal["none", "hmac-sha256"] = "none"
    signature_verified: bool = False
    total_advisories: int = Field(ge=1, strict=True)
    advisories_by_ecosystem: dict[str, int] = Field(default_factory=dict)
    installed_versions: list[str] = Field(default_factory=list)
    can_rollback: bool = False
    rollback_target: str | None = None


class AdvisoryVerifyReceipt(Contract):
    schema_version: Literal["1.0"] = "1.0"
    report_type: Literal["advisory_pack_verify"] = "advisory_pack_verify"
    source_label: str
    valid: Literal[True] = True
    pack_id: str
    pack_version: str
    pack_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature_alg: Literal["none", "hmac-sha256"] = "none"
    signature_verified: bool = False
    total_advisories: int = Field(ge=1, strict=True)
    advisories_by_ecosystem: dict[str, int] = Field(default_factory=dict)


class AdvisoryActionReceipt(Contract):
    schema_version: Literal["1.0"] = "1.0"
    report_type: Literal["advisory_pack_install", "advisory_pack_rollback", "advisory_pack_sync"]
    action: Literal["installed", "already_active", "rolled_back", "synced", "sync_no_new_advisories"]
    previous_version: str | None = None
    added_advisories: int = Field(default=0, ge=0, strict=True)
    queried_packages: int = Field(default=0, ge=0, strict=True)
    status: AdvisoryPackStatus


class _AdvisoryStoreState(Contract):
    schema_version: Literal["1.0"] = "1.0"
    active_file: str | None = None
    history: list[str | None] = Field(default_factory=list, max_length=32)


def _configured_signing_key() -> bytes | None:
    raw = os.environ.get("SENTINELFORGE_PACK_SIGNING_KEY", "").strip()
    return raw.encode("utf-8") if raw else None


def _require_signed_packs() -> bool:
    return os.environ.get("SENTINELFORGE_REQUIRE_SIGNED_PACKS", "").strip().lower() in {
        "1", "true", "yes",
    }


def verify_pack_signature(
    pack: AdvisoryPackManifest,
    *,
    signing_key: bytes | None = None,
    require_signed: bool = False,
) -> bool:
    """Verify optional HMAC-SHA256 pack authenticity without leaking keys."""
    if pack.signature_alg == "none":
        if require_signed:
            raise AdvisoryPackError("advisory_signature_required", 422)
        return False
    if signing_key is None:
        if require_signed:
            raise AdvisoryPackError("advisory_signing_key_missing", 422)
        return False
    expected = sign_advisory_digest(pack.pack_sha256, signing_key)
    if not pack.signature_hex or not hmac.compare_digest(expected, pack.signature_hex):
        raise AdvisoryPackError("advisory_signature_invalid", 422)
    return True


def load_builtin_advisory_pack() -> AdvisoryPackManifest:
    """Load and integrity-verify the packaged offline OSV advisory snapshot."""
    raw = resources.files("sentinelforge.data").joinpath("advisory_pack_v1.json").read_bytes()
    return parse_advisory_pack_bytes(raw)


def parse_advisory_pack_bytes(raw: bytes) -> AdvisoryPackManifest:
    if len(raw) > MAX_ADVISORY_PACK_BYTES:
        raise AdvisoryPackError("advisory_pack_too_large", 413)
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AdvisoryPackError("advisory_pack_invalid_json", 422) from error
    if not isinstance(data, dict):
        raise AdvisoryPackError("advisory_pack_invalid_schema", 422)
    try:
        return AdvisoryPackManifest.model_validate(data)
    except ValidationError as error:
        text_err = str(error)
        for code in (
            "advisory_sha256_mismatch",
            "advisory_duplicate_entry",
            "advisory_missing_upper_bound",
            "advisory_reference_url_invalid",
            "advisory_signature_mismatch",
            "advisory_signature_missing",
        ):
            if code in text_err:
                raise AdvisoryPackError(code, 422) from error
        raise AdvisoryPackError("advisory_pack_invalid_schema", 422) from error


def _atomic_write(destination: Path, content: bytes) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.parent / f".tmp-{uuid4().hex}"
    try:
        with tmp.open("wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, destination)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def _default_osv_post(url: str, payload: dict) -> dict:
    body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "SentinelForge-SCA/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=OSV_HTTP_TIMEOUT_SECONDS) as resp:
            raw = resp.read(MAX_ADVISORY_PACK_BYTES + 1)
    except urllib.error.URLError as error:
        raise AdvisoryPackError("advisory_sync_network_failed", 502) from error
    except OSError as error:
        raise AdvisoryPackError("advisory_sync_network_failed", 502) from error
    if len(raw) > MAX_ADVISORY_PACK_BYTES:
        raise AdvisoryPackError("advisory_sync_response_too_large", 502)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AdvisoryPackError("advisory_sync_invalid_response", 502) from error
    if not isinstance(parsed, dict):
        raise AdvisoryPackError("advisory_sync_invalid_response", 502)
    return parsed


def _default_osv_get(url: str) -> dict:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "SentinelForge-SCA/1.0"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=OSV_HTTP_TIMEOUT_SECONDS) as resp:
            raw = resp.read(512 * 1024 + 1)
    except (urllib.error.URLError, OSError) as error:
        raise AdvisoryPackError("advisory_sync_network_failed", 502) from error
    if len(raw) > 512 * 1024:
        raise AdvisoryPackError("advisory_sync_response_too_large", 502)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise AdvisoryPackError("advisory_sync_invalid_response", 502) from error
    if not isinstance(parsed, dict):
        raise AdvisoryPackError("advisory_sync_invalid_response", 502)
    return parsed


def _map_osv_severity(record: dict) -> RuleSeverity:
    db_specific = record.get("database_specific")
    if isinstance(db_specific, dict):
        sev = str(db_specific.get("severity", "")).upper()
        if sev == "CRITICAL":
            return "critical"
        if sev == "HIGH":
            return "high"
        if sev in {"MODERATE", "MEDIUM"}:
            return "warning"
        if sev == "LOW":
            return "info"
    return "high"


def _advisory_entries_from_osv_record(
    record: dict, *, fallback_ecosystem: OsvEcosystem, fallback_package: str
) -> list[AdvisoryEntry]:
    raw_id = str(record.get("id", "")).strip()
    if not _OSV_ID_RE.fullmatch(raw_id):
        return []
    aliases = record.get("aliases") or []
    cve = next(
        (
            str(alias)
            for alias in aliases
            if isinstance(alias, str) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,7}", alias)
        ),
        None,
    )
    if cve is None and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,7}", raw_id):
        cve = raw_id
    summary = str(record.get("summary") or f"Vulnerabilidad reportada en {fallback_package} ({raw_id})").strip()[:300]
    if len(summary) < 5:
        summary = f"Aviso OSV {raw_id} para {fallback_package}"
    refs = record.get("references") or []
    ref_url = next(
        (
            str(item.get("url"))[:300]
            for item in refs
            if isinstance(item, dict)
            and isinstance(item.get("url"), str)
            and item["url"].startswith("https://")
        ),
        f"https://osv.dev/vulnerability/{raw_id}",
    )
    severity = _map_osv_severity(record)
    entries: list[AdvisoryEntry] = []

    affected_blocks = record.get("affected") or []
    for affected in affected_blocks:
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") or {}
        eco = pkg.get("ecosystem")
        name = pkg.get("name")
        if eco != fallback_ecosystem or not isinstance(name, str) or not name:
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            introduced = "0"
            fixed = None
            last_affected = None
            for ev in rng.get("events") or []:
                if not isinstance(ev, dict):
                    continue
                if "introduced" in ev and isinstance(ev["introduced"], str) and ev["introduced"]:
                    introduced = ev["introduced"][:64]
                if "fixed" in ev and isinstance(ev["fixed"], str) and ev["fixed"]:
                    fixed = ev["fixed"][:64]
                if "last_affected" in ev and isinstance(ev["last_affected"], str) and ev["last_affected"]:
                    last_affected = ev["last_affected"][:64]
            if fixed is None and last_affected is None:
                continue
            remediation = (
                f"Actualiza {name} a la version {fixed} o superior."
                if fixed
                else f"Revisa y sustituye {name} (afectada hasta {last_affected}); consulta el aviso oficial."
            )[:300]
            try:
                entries.append(
                    AdvisoryEntry(
                        id=raw_id,
                        cve=cve,
                        ecosystem=fallback_ecosystem,
                        package=name[:200],
                        introduced=introduced,
                        fixed=fixed,
                        last_affected=last_affected,
                        severity=severity,
                        summary=summary,
                        remediation=remediation,
                        reference_url=ref_url,
                    )
                )
            except ValidationError:
                continue
            break  # One canonical range per affected package entry.
    return entries


class AdvisoryPackManager:
    """Manages active offline OSV advisory packs with atomic staging, HMAC check, and rollback."""

    def __init__(self, store_dir: str | Path | None = None) -> None:
        configured = store_dir or os.environ.get("SENTINELFORGE_ADVISORY_DIR")
        self.store_dir = Path(configured) if configured else DEFAULT_ADVISORY_DIR

    @property
    def _state_path(self) -> Path:
        return self.store_dir / "state.json"

    def _read_state(self) -> _AdvisoryStoreState:
        if not self._state_path.exists():
            return _AdvisoryStoreState()
        try:
            meta = self._state_path.lstat()
            if _is_link(meta) or meta.st_size > 65_536:
                raise AdvisoryPackError("advisory_store_corrupted", 500)
            return _AdvisoryStoreState.model_validate_json(self._state_path.read_bytes())
        except AdvisoryPackError:
            raise
        except (OSError, ValidationError, ValueError) as error:
            raise AdvisoryPackError("advisory_store_corrupted", 500) from error

    def _write_state(self, state: _AdvisoryStoreState) -> None:
        data = (state.model_dump_json(indent=2) + "\n").encode("utf-8")
        _atomic_write(self._state_path, data)

    def _load_installed_file(self, filename: str) -> AdvisoryPackManifest:
        if not _PACK_FILENAME_RE.fullmatch(filename):
            raise AdvisoryPackError("advisory_store_corrupted", 500)
        path = self.store_dir / filename
        try:
            meta = path.lstat()
            if _is_link(meta) or meta.st_size > MAX_ADVISORY_PACK_BYTES:
                raise AdvisoryPackError("advisory_store_corrupted", 500)
            raw = path.read_bytes()
        except AdvisoryPackError:
            raise
        except OSError as error:
            raise AdvisoryPackError("advisory_store_corrupted", 500) from error
        try:
            return parse_advisory_pack_bytes(raw)
        except AdvisoryPackError as error:
            raise AdvisoryPackError("advisory_store_corrupted", 500) from error

    def load_active(self) -> tuple[AdvisoryPackManifest, Literal["builtin", "installed"]]:
        state = self._read_state()
        if state.active_file is None:
            return load_builtin_advisory_pack(), "builtin"
        return self._load_installed_file(state.active_file), "installed"

    def _describe_target(self, target: str | None) -> str:
        if target is None:
            builtin = load_builtin_advisory_pack()
            return f"builtin:{builtin.pack_id}@{builtin.pack_version}"
        manifest = self._load_installed_file(target)
        return f"installed:{manifest.pack_id}@{manifest.pack_version}"

    def _installed_versions(self) -> list[str]:
        if not self.store_dir.is_dir():
            return []
        return [
            entry.name
            for entry in sorted(self.store_dir.iterdir(), key=lambda p: p.name)
            if entry.name != "state.json" and _PACK_FILENAME_RE.fullmatch(entry.name)
        ]

    def status(self) -> AdvisoryPackStatus:
        state = self._read_state()
        pack, active_source = self.load_active()
        sig_verified = False
        try:
            sig_verified = verify_pack_signature(
                pack, signing_key=_configured_signing_key(), require_signed=False
            )
        except AdvisoryPackError:
            sig_verified = False
        rollback_target = None
        if state.history:
            try:
                rollback_target = self._describe_target(state.history[-1])
            except AdvisoryPackError:
                rollback_target = None
        return AdvisoryPackStatus(
            active_source=active_source,
            pack_id=pack.pack_id,
            pack_version=pack.pack_version,
            pack_sha256=pack.pack_sha256,
            source=pack.source,
            signature_alg=pack.signature_alg,
            signature_verified=sig_verified,
            total_advisories=len(pack.advisories),
            advisories_by_ecosystem=pack.advisories_by_ecosystem(),
            installed_versions=self._installed_versions(),
            can_rollback=rollback_target is not None,
            rollback_target=rollback_target,
        )

    def verify_file(
        self,
        root: Path,
        relative_path: str,
        *,
        signing_key: bytes | None = None,
        require_signed: bool | None = None,
    ) -> AdvisoryVerifyReceipt:
        try:
            label, raw = _load_local_data(
                root, relative_path, suffix=".json", max_bytes=MAX_ADVISORY_PACK_BYTES
            )
        except LocalSourceError as error:
            status = (
                413 if error.code == "source_too_large"
                else 404 if error.code == "source_not_found" else 422
            )
            raise AdvisoryPackError(error.code, status) from error
        pack = parse_advisory_pack_bytes(raw)
        key = _configured_signing_key() if signing_key is None else signing_key
        req = _require_signed_packs() if require_signed is None else require_signed
        sig_ok = verify_pack_signature(pack, signing_key=key, require_signed=req)
        return AdvisoryVerifyReceipt(
            source_label=label,
            pack_id=pack.pack_id,
            pack_version=pack.pack_version,
            pack_sha256=pack.pack_sha256,
            signature_alg=pack.signature_alg,
            signature_verified=sig_ok,
            total_advisories=len(pack.advisories),
            advisories_by_ecosystem=pack.advisories_by_ecosystem(),
        )

    def _activate_manifest(
        self,
        pack: AdvisoryPackManifest,
        *,
        report_type: Literal["advisory_pack_install", "advisory_pack_sync"],
        added: int = 0,
        queried: int = 0,
    ) -> AdvisoryActionReceipt:
        current_pack, _ = self.load_active()
        state = self._read_state()
        if current_pack.pack_sha256 == pack.pack_sha256:
            return AdvisoryActionReceipt(
                report_type=report_type,
                action="already_active" if report_type == "advisory_pack_install" else "sync_no_new_advisories",
                previous_version=f"{current_pack.pack_id}@{current_pack.pack_version}",
                added_advisories=0,
                queried_packages=queried,
                status=self.status(),
            )
        filename = f"{pack.pack_id}-{pack.pack_version}-{pack.pack_sha256[:12]}.json"
        canonical_bytes = (pack.model_dump_json(indent=2) + "\n").encode("utf-8")
        _atomic_write(self.store_dir / filename, canonical_bytes)
        new_history = [*state.history, state.active_file][-32:]
        self._write_state(_AdvisoryStoreState(active_file=filename, history=new_history))
        return AdvisoryActionReceipt(
            report_type=report_type,
            action="installed" if report_type == "advisory_pack_install" else "synced",
            previous_version=f"{current_pack.pack_id}@{current_pack.pack_version}",
            added_advisories=added,
            queried_packages=queried,
            status=self.status(),
        )

    def install_file(
        self,
        root: Path,
        relative_path: str,
        *,
        signing_key: bytes | None = None,
        require_signed: bool | None = None,
    ) -> AdvisoryActionReceipt:
        try:
            _, raw = _load_local_data(
                root, relative_path, suffix=".json", max_bytes=MAX_ADVISORY_PACK_BYTES
            )
        except LocalSourceError as error:
            status = (
                413 if error.code == "source_too_large"
                else 404 if error.code == "source_not_found" else 422
            )
            raise AdvisoryPackError(error.code, status) from error
        pack = parse_advisory_pack_bytes(raw)
        key = _configured_signing_key() if signing_key is None else signing_key
        req = _require_signed_packs() if require_signed is None else require_signed
        verify_pack_signature(pack, signing_key=key, require_signed=req)
        return self._activate_manifest(pack, report_type="advisory_pack_install")

    def rollback(self) -> AdvisoryActionReceipt:
        state = self._read_state()
        if not state.history:
            raise AdvisoryPackError("advisory_rollback_unavailable", 409)
        current_pack, _ = self.load_active()
        previous_file = state.history[-1]
        if previous_file is not None:
            self._load_installed_file(previous_file)
        self._write_state(_AdvisoryStoreState(active_file=previous_file, history=state.history[:-1]))
        return AdvisoryActionReceipt(
            report_type="advisory_pack_rollback",
            action="rolled_back",
            previous_version=f"{current_pack.pack_id}@{current_pack.pack_version}",
            status=self.status(),
        )

    def sync_from_osv(
        self,
        queries: list[tuple[OsvEcosystem, str, str]],
        *,
        allow_external: bool = False,
        post_json: Callable[[str, dict], dict] | None = None,
        get_json: Callable[[str], dict] | None = None,
    ) -> AdvisoryActionReceipt:
        """Query OSV.dev for explicit (ecosystem, package, version) coordinates and update local pack.

        Requires explicit `allow_external=True`; never transmits source code, host paths, or secrets.
        """
        if not allow_external:
            raise AdvisoryPackError("advisory_external_consent_required", 403)
        deduped = sorted(set(queries))[:100]
        if not deduped:
            return AdvisoryActionReceipt(
                report_type="advisory_pack_sync",
                action="sync_no_new_advisories",
                previous_version=None,
                added_advisories=0,
                queried_packages=0,
                status=self.status(),
            )
        poster = post_json or _default_osv_post
        getter = get_json or _default_osv_get

        batch_body = {
            "queries": [
                {"package": {"ecosystem": eco, "name": pkg}, "version": ver}
                for eco, pkg, ver in deduped
            ]
        }
        batch_resp = poster(OSV_BATCH_URL, batch_body)
        results = batch_resp.get("results")
        if not isinstance(results, list):
            raise AdvisoryPackError("advisory_sync_invalid_response", 502)

        current_pack, _ = self.load_active()
        existing_keys = {
            (e.id, e.ecosystem, e.package.lower()) for e in current_pack.advisories
        }
        new_entries: list[AdvisoryEntry] = []
        seen_vuln_ids: set[str] = set()

        for (eco, pkg, _), res in zip(deduped, results, strict=False):
            if not isinstance(res, dict):
                continue
            for vuln_stub in res.get("vulns") or []:
                if not isinstance(vuln_stub, dict):
                    continue
                vid = str(vuln_stub.get("id", "")).strip()
                if not _OSV_ID_RE.fullmatch(vid) or vid in seen_vuln_ids:
                    continue
                seen_vuln_ids.add(vid)
                # Batch API may return full record or stub with id only; fetch details if needed.
                record = (
                    vuln_stub
                    if "affected" in vuln_stub
                    else getter(OSV_VULN_URL_PREFIX + vid)
                )
                for entry in _advisory_entries_from_osv_record(
                    record, fallback_ecosystem=eco, fallback_package=pkg
                ):
                    key = (entry.id, entry.ecosystem, entry.package.lower())
                    if key not in existing_keys:
                        existing_keys.add(key)
                        new_entries.append(entry)

        if not new_entries:
            return AdvisoryActionReceipt(
                report_type="advisory_pack_sync",
                action="sync_no_new_advisories",
                previous_version=f"{current_pack.pack_id}@{current_pack.pack_version}",
                added_advisories=0,
                queried_packages=len(deduped),
                status=self.status(),
            )

        merged_advisories = [
            entry.model_dump(mode="json")
            for entry in [*current_pack.advisories, *new_entries][:MAX_ADVISORIES_PER_PACK]
        ]
        # Bump patch version cleanly on each synced snapshot.
        base_ver = current_pack.pack_version.split("-", 1)[0]
        parts = [int(x) for x in base_ver.split(".")]
        next_version = f"{parts[0]}.{parts[1]}.{parts[2] + 1}-osv"
        now_iso = datetime.now(UTC).isoformat()
        sealed = seal_advisory_pack_payload(
            {
                "schema_version": "1.0",
                "pack_id": current_pack.pack_id,
                "pack_version": next_version,
                "created_at": now_iso,
                "source": "osv.dev-sync",
                "description": f"Paquete OSV actualizado localmente ({len(new_entries)} aviso(s) nuevo(s)).",
                "advisories": merged_advisories,
            },
            signing_key=_configured_signing_key(),
        )
        new_pack = AdvisoryPackManifest.model_validate(sealed)
        return self._activate_manifest(
            new_pack,
            report_type="advisory_pack_sync",
            added=len(new_entries),
            queried=len(deduped),
        )


def load_active_advisory_pack(store_dir: str | Path | None = None) -> AdvisoryPackManifest:
    pack, _ = AdvisoryPackManager(store_dir).load_active()
    return pack
