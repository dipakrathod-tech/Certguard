from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certguard.agent.adapters.base import AdapterResult
from certguard.agent.state import AgentInstanceState, InstanceStore
from certguard.agent.tls_probe import TlsProbeError, TlsProbeResult
from certguard.protocol.messages import CsrDirective, DeployDirective


class _FakeAdapter:
    name = "nginx"

    def __init__(
        self,
        *,
        validate_ok: bool = True,
        reload_ok: bool = True,
        key_group: str | None = None,
    ) -> None:
        self.validate_ok = validate_ok
        self.reload_ok = reload_ok
        self._key_group = key_group
        self.validate_calls = 0
        self.reload_calls = 0

    @property
    def key_group(self) -> str | None:
        return self._key_group

    async def validate(self) -> AdapterResult:
        self.validate_calls += 1
        return AdapterResult(
            ok=self.validate_ok,
            exit_code=0 if self.validate_ok else 1,
            stdout="ok" if self.validate_ok else "",
            stderr="" if self.validate_ok else "nginx: configuration test failed",
        )

    async def reload(self) -> AdapterResult:
        self.reload_calls += 1
        return AdapterResult(
            ok=self.reload_ok,
            exit_code=0 if self.reload_ok else 1,
            stdout="reloaded" if self.reload_ok else "",
            stderr="" if self.reload_ok else "reload failed",
        )


def _sign_csr(csr_pem: str, *, extra_sans: Sequence[str] = ()) -> tuple[str, str, datetime]:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    dns_names = list(san.get_values_for_type(x509.DNSName))
    dns_names.extend(extra_sans)
    now = datetime.now(UTC).replace(microsecond=0)
    not_after = now + timedelta(days=30)
    cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fake CA")]))
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in dns_names]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return pem, fp, not_after


def _make_probe(served_fp_holder: list[str], *, fail_for: set[str] | None = None):
    async def _probe(
        host: str,
        _port: int,
        _sni: str,
        expected_fp: str,
        _ids: tuple[str, ...],
    ) -> TlsProbeResult:
        if fail_for is not None and expected_fp in fail_for:
            raise TlsProbeError("forced probe fail", attempts=3, last_error="mismatch")
        if served_fp_holder[0] != expected_fp:
            raise TlsProbeError(
                f"expected {expected_fp}, got {served_fp_holder[0]}",
                attempts=2,
                last_error="fingerprint mismatch",
            )
        now = datetime.now(UTC)
        return TlsProbeResult(
            leaf_fingerprint_sha256=expected_fp,
            not_before=now - timedelta(minutes=5),
            not_after=now + timedelta(days=30),
            sans=("example.com",),
            attempts=1,
            connected_host=host,
        )

    return _probe


async def test_prepare_csr_is_idempotent_and_isolates_pending_key(tmp_path: Path) -> None:
    store = InstanceStore(tmp_path)
    directive = CsrDirective(
        generation=1,
        identifiers=("example.com", "*.example.com"),
        key_algorithm="ecdsa-p256",
        rekey=True,
    )
    first = store.prepare_csr("inst-1", directive)
    second = store.prepare_csr("inst-1", directive)
    assert first == second

    key_path = store.instance_dir("inst-1") / "pending" / "gen-1" / "private.key"
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert not (store.instance_dir("inst-1") / "current").exists()


async def test_full_deploy_stale_skip_validation_reject_and_rollback(
    tmp_path: Path,
) -> None:
    store = InstanceStore(tmp_path)
    served = [""]
    probe = _make_probe(served)
    adapter = _FakeAdapter()

    csr1 = store.prepare_csr(
        "inst-1",
        CsrDirective(generation=1, identifiers=("example.com",), rekey=True),
    )
    pem1, fp1, _ = _sign_csr(csr1.csr_pem)
    served[0] = fp1
    rep1 = await store.apply_deploy(
        "inst-1",
        DeployDirective(
            generation=1,
            deployment_epoch=1,
            revision="gen-1-a",
            fullchain_pem=pem1,
            adapter="nginx",
            listen_address="0.0.0.0",
            listen_port=443,
            sni_hostname="example.com",
        ),
        adapter,
        probe,
    )
    assert rep1.outcome == "verified"
    assert rep1.served_fingerprint_sha256 == fp1
    assert os.readlink(store.instance_dir("inst-1") / "current") == "releases/gen-1-a"
    assert not (store.instance_dir("inst-1") / "pending" / "gen-1").exists()

    # Duplicate epoch returns skipped_stale without reloading.
    reloads_before = adapter.reload_calls
    stale = await store.apply_deploy(
        "inst-1",
        DeployDirective(
            generation=1,
            deployment_epoch=1,
            revision="gen-1-a",
            fullchain_pem=pem1,
            adapter="nginx",
            listen_address="0.0.0.0",
            listen_port=443,
            sni_hostname="example.com",
        ),
        adapter,
        probe,
    )
    assert stale.outcome == "skipped_stale"
    assert adapter.reload_calls == reloads_before

    # Validation failure removes candidate release and leaves current untouched.
    csr2 = store.prepare_csr(
        "inst-1",
        CsrDirective(generation=2, identifiers=("example.com",), rekey=True),
    )
    pem2, fp2, _ = _sign_csr(csr2.csr_pem)
    bad_validate = _FakeAdapter(validate_ok=False)
    rejected = await store.apply_deploy(
        "inst-1",
        DeployDirective(
            generation=2,
            deployment_epoch=2,
            revision="gen-2-bad",
            fullchain_pem=pem2,
            adapter="nginx",
            listen_address="0.0.0.0",
            listen_port=443,
            sni_hostname="example.com",
        ),
        bad_validate,
        probe,
    )
    assert rejected.outcome == "rejected_validation"
    assert "configuration test failed" in rejected.logs
    assert bad_validate.reload_calls == 0
    assert not (store.instance_dir("inst-1") / "releases" / "gen-2-bad").exists()
    assert os.readlink(store.instance_dir("inst-1") / "current") == "releases/gen-1-a"

    # Probe failure rolls back to gen-1-a and verifies old fingerprint.
    rollback_adapter = _FakeAdapter(validate_ok=True, reload_ok=True)
    rolled = await store.apply_deploy(
        "inst-1",
        DeployDirective(
            generation=2,
            deployment_epoch=3,
            revision="gen-2-rb",
            fullchain_pem=pem2,
            adapter="nginx",
            listen_address="0.0.0.0",
            listen_port=443,
            sni_hostname="example.com",
        ),
        rollback_adapter,
        _make_probe(served, fail_for={fp2}),
    )
    assert rolled.outcome == "rolled_back"
    assert rolled.observed_revision == "gen-1-a"
    assert rolled.served_fingerprint_sha256 == fp1
    assert rollback_adapter.reload_calls == 2
    assert os.readlink(store.instance_dir("inst-1") / "current") == "releases/gen-1-a"
    assert store.load_state("inst-1").last_attempted_epoch == 3
    assert store.load_state("inst-1").in_progress_epoch is None
    assert list(store.instance_dir("inst-1").rglob("*.tmp")) == []


async def test_initial_deploy_rollback_spki_mismatch_and_reused_key(tmp_path: Path) -> None:
    store = InstanceStore(tmp_path)
    adapter = _FakeAdapter(validate_ok=True, reload_ok=False)
    csr1 = store.prepare_csr(
        "inst-init",
        CsrDirective(generation=1, identifiers=("example.com",), rekey=True),
    )
    pem1, fp1, _ = _sign_csr(csr1.csr_pem)
    rolled = await store.apply_deploy(
        "inst-init",
        DeployDirective(
            generation=1,
            deployment_epoch=1,
            revision="gen-1-init",
            fullchain_pem=pem1,
            adapter="nginx",
            listen_address="0.0.0.0",
            listen_port=443,
            sni_hostname="example.com",
        ),
        adapter,
        _make_probe([fp1]),
    )
    assert rolled.outcome == "rolled_back"
    assert "no previous revision" in rolled.logs
    assert not (store.instance_dir("inst-init") / "current").exists()

    # Mismatched SPKI fails before touching current.
    other_csr = store.prepare_csr(
        "inst-other",
        CsrDirective(generation=1, identifiers=("example.com",), rekey=True),
    )
    other_pem, _, _ = _sign_csr(other_csr.csr_pem)
    bad_spki = await store.apply_deploy(
        "inst-init",
        DeployDirective(
            generation=1,
            deployment_epoch=2,
            revision="gen-1-wrong",
            fullchain_pem=other_pem,
            adapter="nginx",
            listen_address="0.0.0.0",
            listen_port=443,
            sni_hostname="example.com",
        ),
        _FakeAdapter(),
        _make_probe([fp1]),
    )
    assert bad_spki.outcome == "rejected_validation"
    assert "public key" in bad_spki.logs

    # Deploy gen-1 successfully, then reuse key for gen-2 (rekey=False).
    ok_adapter = _FakeAdapter()
    ok1 = await store.apply_deploy(
        "inst-init",
        DeployDirective(
            generation=1,
            deployment_epoch=3,
            revision="gen-1-ok",
            fullchain_pem=pem1,
            adapter="nginx",
            listen_address="0.0.0.0",
            listen_port=443,
            sni_hostname="example.com",
        ),
        ok_adapter,
        _make_probe([fp1]),
    )
    assert ok1.outcome == "verified"

    csr2 = store.prepare_csr(
        "inst-init",
        CsrDirective(generation=2, identifiers=("example.com",), rekey=False),
    )
    assert csr2.public_key_spki_sha256 == csr1.public_key_spki_sha256


async def test_recover_in_progress_commits_or_rolls_back(tmp_path: Path) -> None:
    store = InstanceStore(tmp_path)
    served = [""]
    adapter = _FakeAdapter()

    csr1 = store.prepare_csr(
        "inst-rec",
        CsrDirective(generation=1, identifiers=("example.com",), rekey=True),
    )
    pem1, fp1, _ = _sign_csr(csr1.csr_pem)
    served[0] = fp1
    assert (
        await store.apply_deploy(
            "inst-rec",
            DeployDirective(
                generation=1,
                deployment_epoch=1,
                revision="gen-1-r1",
                fullchain_pem=pem1,
                adapter="nginx",
                listen_address="0.0.0.0",
                listen_port=443,
                sni_hostname="example.com",
            ),
            adapter,
            _make_probe(served),
        )
    ).outcome == "verified"

    # Stage gen-2 and simulate crash after symlink swap while old cert is still served.
    csr2 = store.prepare_csr(
        "inst-rec",
        CsrDirective(generation=2, identifiers=("example.com",), rekey=True),
    )
    pem2, fp2, _ = _sign_csr(csr2.csr_pem)

    rel2 = store.instance_dir("inst-rec") / "releases" / "gen-2-r2"
    rel2.mkdir(parents=True)
    (rel2 / "fullchain.crt").write_text(pem2, encoding="utf-8")
    (rel2 / "private.key").write_bytes(
        (store.instance_dir("inst-rec") / "pending" / "gen-2" / "private.key").read_bytes()
    )
    (rel2 / "metadata.json").write_text(
        f'{{"instance_id":"inst-rec","generation":2,"deployment_epoch":2,"revision":"gen-2-r2",'
        f'"leaf_fingerprint_sha256":"{fp2}","not_after":"{(datetime.now(UTC) + timedelta(days=30)).isoformat()}",'
        f'"adapter":"nginx","listen_address":"0.0.0.0","listen_port":443,"sni_hostname":"example.com"}}',
        encoding="utf-8",
    )
    current = store.instance_dir("inst-rec") / "current"
    current.unlink()
    os.symlink("releases/gen-2-r2", current)
    store.save_state(
        AgentInstanceState(
            instance_id="inst-rec",
            active_revision="gen-1-r1",
            previous_revision=None,
            last_attempted_epoch=1,
            in_progress_epoch=2,
        )
    )

    restarted = InstanceStore(tmp_path)
    assert restarted.list_in_progress_instances() == ("inst-rec",)
    rb = await restarted.recover_in_progress("inst-rec", adapter, _make_probe(served))
    assert rb is not None and rb.outcome == "rolled_back"
    assert os.readlink(current) == "releases/gen-1-r1"
    assert restarted.load_state("inst-rec").in_progress_epoch is None
    assert restarted.load_state("inst-rec").last_attempted_epoch == 2

    # Now simulate crash after reload succeeded (live TLS serves fp2) before state.json commit.
    current.unlink()
    os.symlink("releases/gen-2-r2", current)
    served[0] = fp2
    restarted.save_state(
        AgentInstanceState(
            instance_id="inst-rec",
            active_revision="gen-1-r1",
            previous_revision=None,
            last_attempted_epoch=2,
            in_progress_epoch=3,
        )
    )
    restarted2 = InstanceStore(tmp_path)
    ok = await restarted2.recover_in_progress("inst-rec", adapter, _make_probe(served))
    assert ok is not None and ok.outcome == "verified"
    assert ok.observed_revision == "gen-2-r2"
    assert restarted2.load_state("inst-rec").active_revision == "gen-2-r2"
    assert restarted2.load_state("inst-rec").previous_revision == "gen-1-r1"
    assert restarted2.load_state("inst-rec").in_progress_epoch is None
    assert restarted2.load_state("inst-rec").last_attempted_epoch == 3
    assert not (store.instance_dir("inst-rec") / "pending" / "gen-2").exists()


async def test_apply_deploy_does_not_mutate_active_release_and_rejects_expired_cert(
    tmp_path: Path,
) -> None:
    store = InstanceStore(tmp_path)
    adapter = _FakeAdapter(validate_ok=True)
    csr = store.prepare_csr(
        "inst-safe",
        CsrDirective(
            generation=1,
            identifiers=("example.com",),
            key_algorithm="ecdsa-p256",
            rekey=True,
        ),
    )
    cert_pem, fp1, _ = _sign_csr(csr.csr_pem)
    served = [fp1]
    ok = await store.apply_deploy(
        "inst-safe",
        DeployDirective(
            generation=1,
            deployment_epoch=1,
            revision="gen-1-r1",
            fullchain_pem=cert_pem,
            adapter="nginx",
            listen_address="127.0.0.1",
            listen_port=443,
            sni_hostname="example.com",
        ),
        adapter,
        _make_probe(served),
    )
    assert ok.outcome == "verified"

    meta_path = store.instance_dir("inst-safe") / "releases" / "gen-1-r1" / "metadata.json"
    orig_meta_bytes = meta_path.read_bytes()
    fail_adapter = _FakeAdapter(validate_ok=False)
    retry = await store.apply_deploy(
        "inst-safe",
        DeployDirective(
            generation=1,
            deployment_epoch=2,
            revision="gen-1-r1",
            fullchain_pem=cert_pem,
            adapter="nginx",
            listen_address="127.0.0.1",
            listen_port=443,
            sni_hostname="example.com",
        ),
        fail_adapter,
        _make_probe(served),
    )
    assert retry.outcome == "rejected_validation"
    assert meta_path.read_bytes() == orig_meta_bytes

    # Expired cert must be rejected up front before staging/reload.
    csr2 = store.prepare_csr(
        "inst-exp",
        CsrDirective(
            generation=1,
            identifiers=("exp.example.com",),
            key_algorithm="ecdsa-p256",
            rekey=True,
        ),
    )
    raw_csr = x509.load_pem_x509_csr(csr2.csr_pem.encode("ascii"))
    ca_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC).replace(microsecond=0)
    expired_pem = (
        x509.CertificateBuilder()
        .subject_name(raw_csr.subject)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA")]))
        .public_key(raw_csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=10))
        .not_valid_after(now - timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("exp.example.com")]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode("ascii")
    )
    exp_adapter = _FakeAdapter(validate_ok=True)
    res = await store.apply_deploy(
        "inst-exp",
        DeployDirective(
            generation=1,
            deployment_epoch=1,
            revision="gen-1-exp",
            fullchain_pem=expired_pem,
            adapter="nginx",
            listen_address="127.0.0.1",
            listen_port=443,
            sni_hostname="exp.example.com",
        ),
        exp_adapter,
        _make_probe(served),
    )
    assert res.outcome == "rejected_validation"
    assert exp_adapter.validate_calls == 0
    assert exp_adapter.reload_calls == 0


async def test_durable_pending_report_recovery_adapter_and_multi_san_probe(
    tmp_path: Path,
) -> None:
    store = InstanceStore(tmp_path)
    adapter = _FakeAdapter(validate_ok=True)
    csr = store.prepare_csr(
        "inst-dur",
        CsrDirective(
            generation=1,
            identifiers=("a.example.com", "b.example.com"),
            key_algorithm="ecdsa-p256",
            rekey=True,
        ),
    )
    cert_pem, fp1, _ = _sign_csr(csr.csr_pem)
    served = [fp1]
    res = await store.apply_deploy(
        "inst-dur",
        DeployDirective(
            generation=1,
            deployment_epoch=1,
            revision="gen-1-dur",
            fullchain_pem=cert_pem,
            adapter="nginx",
            listen_address="127.0.0.1",
            listen_port=443,
            sni_hostname="a.example.com",
        ),
        adapter,
        _make_probe(served),
    )
    assert res.outcome == "verified"

    # Durable pending_report survives restart and clears only on matching epoch.
    restarted = InstanceStore(tmp_path)
    pending = restarted.list_pending_reports()
    assert len(pending) == 1
    assert pending[0].instance_id == "inst-dur"
    assert pending[0].deployment_epoch == 1
    assert pending[0].outcome == "verified"
    assert restarted.clear_pending_report("inst-dur", 99) is False
    assert len(restarted.list_pending_reports()) == 1
    assert restarted.clear_pending_report("inst-dur", 1) is True
    assert restarted.list_pending_reports() == ()

    # get_recovery_adapter resolves persisted adapter metadata (or None when missing).
    assert restarted.get_recovery_adapter("inst-dur") == "nginx"
    assert restarted.get_recovery_adapter("inst-missing") is None

    # recover_in_progress passes full SAN list from pending/gen-<gen>/csr.json.
    csr2 = restarted.prepare_csr(
        "inst-dur",
        CsrDirective(
            generation=2,
            identifiers=("a.example.com", "b.example.com"),
            key_algorithm="ecdsa-p256",
            rekey=True,
        ),
    )
    cert2_pem, fp2, not_after2 = _sign_csr(csr2.csr_pem)
    rel2 = restarted.instance_dir("inst-dur") / "releases" / "gen-2-dur"
    rel2.mkdir(parents=True)
    import json

    (rel2 / "metadata.json").write_text(
        json.dumps(
            {
                "instance_id": "inst-dur",
                "generation": 2,
                "deployment_epoch": 2,
                "revision": "gen-2-dur",
                "leaf_fingerprint_sha256": fp2,
                "not_after": not_after2.isoformat(),
                "adapter": "nginx",
                "listen_address": "127.0.0.1",
                "listen_port": 443,
                "sni_hostname": "a.example.com",
            }
        ),
        encoding="utf-8",
    )
    (rel2 / "fullchain.crt").write_text(cert2_pem, encoding="utf-8")
    current = restarted.instance_dir("inst-dur") / "current"
    current.unlink()
    current.symlink_to("releases/gen-2-dur")
    restarted.save_state(
        AgentInstanceState(
            instance_id="inst-dur",
            active_revision="gen-1-dur",
            previous_revision=None,
            last_attempted_epoch=1,
            in_progress_epoch=2,
        )
    )
    seen_ids: list[tuple[str, ...]] = []

    async def _capturing_probe(
        host: str,
        _port: int,
        _sni: str,
        expected_fp: str,
        ids: tuple[str, ...],
    ) -> TlsProbeResult:
        seen_ids.append(ids)
        now = datetime.now(UTC)
        return TlsProbeResult(
            leaf_fingerprint_sha256=expected_fp,
            not_before=now - timedelta(minutes=5),
            not_after=now + timedelta(days=30),
            sans=ids,
            attempts=1,
            connected_host=host,
        )

    rec = await restarted.recover_in_progress("inst-dur", adapter, _capturing_probe)
    assert rec is not None and rec.outcome == "verified"
    assert seen_ids == [("a.example.com", "b.example.com")]
