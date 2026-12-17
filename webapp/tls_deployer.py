"""
FlexEdgeAdmin — TLS Deployment orchestrator.

Executes the full pipeline for a single TLSDeployment:
  1. Import TLSServerCredential into SMC
  2. Create host objects (public + private)
  3. Assign credential to engine TLS inspection
  4. Create/verify policy rule with deep inspection + decryption
  5. Upload/refresh policy on the engine
"""
import logging
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.backends import default_backend

from shared.db import db
from webapp.models import (
    ManagedCertificate, TLSDeployment, TLSDeploymentLog, ApiKey, Tenant,
)
from webapp.smc_tls_client import (
    DeployResult, SMCConfig, smc_session,
    import_tls_credential, ensure_host, assign_tls_to_engine,
    get_engine_tls_credentials, get_engine_active_policy,
    find_tls_rule, create_tls_inspection_rule, policy_upload,
)

logger = logging.getLogger(__name__)


def deployment_refusal(dep: TLSDeployment) -> str | None:
    """Why ``dep`` may NOT be executed — None when it may (security review
    2026-11-25). The SMC connection is built from the deployment's DOMAIN
    (its bound API key + SMC admin-domain), never from the tenant / API-key
    ids stored on the row (they came from the deploy form); so the row must
    have an active Domain with an active key, and any stored pair must agree
    with that Domain's."""
    if dep is None:
        return "deployment not found"
    d = dep.domain
    if d is None or not d.is_active:
        return "the deployment has no active Domain"
    ak = d.api_key
    if ak is None or not ak.is_active:
        return "the Domain's API key is missing or inactive"
    if dep.api_key_id is not None and dep.api_key_id != ak.id:
        return "the deployment's API key is not its Domain's"
    if dep.tenant_id is not None and dep.tenant_id != ak.tenant_id:
        return "the deployment's tenant is not its Domain's"
    return None


def _smc_cfg_for_deployment(dep: TLSDeployment) -> SMCConfig:
    """SMCConfig from the deployment's Domain: its bound API key (server
    settings absorbed onto api_keys in Phase A, tenant as fallback) and the
    Domain's SMC admin-domain. Call deployment_refusal() first."""
    d = dep.domain
    ak = d.api_key
    tenant = ak.tenant
    return SMCConfig(
        url=ak.smc_url or (tenant.smc_url if tenant is not None else ""),
        api_key=ak.decrypted_key,
        domain=d.smc_domain_name or "",
        api_version=(ak.api_version or (tenant.api_version if tenant is not None else "") or ""),
        verify_ssl=ak.verify_ssl,
        timeout=ak.timeout or (tenant.timeout if tenant is not None else 120),
    )


def execute_deployment_inside_session(dep: TLSDeployment,
                                      cert_fullchain: str,
                                      cert_privkey: str) -> DeployResult:
    """Run the 5-step TLS pipeline assuming an SMC session is already open.

    Used by:
      * the queue handler (`shared/queue_runner.py:_handle_deploy_tls`),
        which runs inside a session opened by the queue runner;
      * `execute_deployment()` below, which opens its own session and
        delegates here for the orchestration body.

    Steps:
      1. Import TLS credential (delete-and-recreate)
      2. Create source/dest Host elements
      3. Assign credential to engine TLS inspection
      4. Find-or-create policy rule
      5. Upload policy to engine

    Returns a populated `DeployResult` with `steps[]` for the queue UI's
    expanded-detail view (Q19/b).
    """
    result = DeployResult()

    # Pre-flight: check certificate is not expired
    try:
        cert = x509.load_pem_x509_certificate(
            cert_fullchain.encode("utf-8"), default_backend())
        now = datetime.now(timezone.utc)
        if cert.not_valid_after_utc < now:
            result.add_step("check_expiration", "failed",
                            f"Certificate expired on {cert.not_valid_after_utc.isoformat()}")
            result.error = f"Certificate expired on {cert.not_valid_after_utc.date()}"
            return result
        result.add_step("check_expiration", "ok",
                        f"Valid until {cert.not_valid_after_utc.date()}")
    except Exception as e:
        result.add_step("check_expiration", "warning",
                        f"Could not parse certificate: {e}")

    tls_cred_name = f"LE-{dep.service_name}"
    section_name = f"Service {dep.service_name} - TLS Protection"

    # Step 1: Import TLS credential
    try:
        import_tls_credential(tls_cred_name, cert_fullchain, cert_privkey)
        result.tls_credential_name = tls_cred_name
        result.add_step("import_tls_credential", "ok", tls_cred_name)
    except Exception as e:
        result.add_step("import_tls_credential", "failed", str(e))
        result.error = f"TLS credential import failed: {e}"
        return result

    # Step 2: Create host objects
    pub_host_name = f"{dep.service_name}-PublicIPv4"
    priv_host_name = f"{dep.service_name}-PrivateIPv4"
    try:
        ensure_host(pub_host_name, dep.public_ipv4)
        result.host_public_name = pub_host_name
        result.add_step("create_host_public", "ok", f"{pub_host_name} ({dep.public_ipv4})")
    except Exception as e:
        result.add_step("create_host_public", "failed", str(e))
        result.error = f"Public host creation failed: {e}"
        return result

    try:
        ensure_host(priv_host_name, dep.private_ipv4)
        result.host_private_name = priv_host_name
        result.add_step("create_host_private", "ok", f"{priv_host_name} ({dep.private_ipv4})")
    except Exception as e:
        result.add_step("create_host_private", "failed", str(e))
        result.error = f"Private host creation failed: {e}"
        return result

    # Step 3: Assign TLS credential to engine
    try:
        current = [c["name"] for c in get_engine_tls_credentials(dep.engine_name)]
        result.add_step("check_engine_tls", "ok", f"Current: {current}")
        assign_tls_to_engine(dep.engine_name, tls_cred_name)
        result.add_step("assign_tls_to_engine", "ok", tls_cred_name)
    except Exception as e:
        result.add_step("assign_tls_to_engine", "failed", str(e))
        result.error = f"Engine TLS assignment failed: {e}"
        return result

    # Step 4: Policy rule
    try:
        policy_name = get_engine_active_policy(dep.engine_name)
        if not policy_name:
            result.add_step("get_active_policy", "warning", "Could not determine active policy")
        else:
            result.add_step("get_active_policy", "ok", policy_name)
            existing = find_tls_rule(policy_name, priv_host_name, section_name)
            if existing:
                result.policy_rule_name = existing["name"]
                result.add_step("check_tls_rule", "ok", f"Exists: {existing['name']}")
            else:
                rule_name = create_tls_inspection_rule(
                    policy_name, dep.service_name, pub_host_name,
                    priv_host_name, section_name,
                )
                result.policy_rule_name = rule_name
                result.add_step("create_tls_rule", "ok", rule_name)
            result.policy_section_name = section_name
    except Exception as e:
        result.add_step("policy_rule", "failed", str(e))
        logger.warning("Policy rule step failed: %s", e)

    # Step 5: Policy upload
    try:
        upload_result = policy_upload(dep.engine_name)
        result.add_step("policy_upload", "ok", upload_result)
    except Exception as e:
        result.add_step("policy_upload", "failed", str(e))
        logger.warning("Policy upload failed: %s", e)

    result.success = True
    return result


def execute_deployment(dep: TLSDeployment, smc_cfg: SMCConfig,
                       cert_fullchain: str, cert_privkey: str) -> DeployResult:
    """Open an SMC session and delegate to ``execute_deployment_inside_session``.

    Kept for callers that don't already own a session (legacy callers,
    standalone scripts). Phase E.2 routes go through the queue runner
    which opens the session itself.
    """
    result = DeployResult()
    try:
        with smc_session(smc_cfg):
            return execute_deployment_inside_session(
                dep, cert_fullchain, cert_privkey,
            )
    except Exception as e:
        result.error = f"SMC session error: {e}"
        result.add_step("smc_session", "failed", str(e))
    return result


# ── Lineage ownership (Domain-scoping sweep 2026-11-25) ─────────────────
#
# A certificate row only names a directory (`certbot_lineage`); the private
# key deployed is whatever sits there. Before any SMC call, the directory
# must be a lineage of one of FlexEdge's own certificate stores and must not
# be another Domain's.

LEGACY_CERTBOT_LIVE_DIR = "/etc/letsencrypt/live"     # pre-LE.2 default


def lineage_roots() -> list[str]:
    """The directories whose direct children are acceptable lineages: the
    certbot live dir (app config / $CERTBOT_LIVE_DIR), the PFX-import store
    ($FEA_PFX_DIR) and the pre-LE.2 certbot default."""
    import os
    from shared import paths as _paths
    roots = []
    try:
        from flask import current_app, has_app_context
        if has_app_context() and current_app.config.get("CERTBOT_LIVE_DIR"):
            roots.append(current_app.config["CERTBOT_LIVE_DIR"])
    except Exception:
        pass
    roots += [_paths.certbot_live_dir(), _paths.pfx_dir(), LEGACY_CERTBOT_LIVE_DIR]
    return [os.path.realpath(str(r)) for r in roots if r]


def lineage_in_store(path: str) -> bool:
    """True when ``path`` resolves to a direct child of a lineage root."""
    import os
    if not path:
        return False
    real = os.path.realpath(str(path))
    return os.path.dirname(real) in lineage_roots()


def lineage_rows(path: str, *, exclude_cert_id=None) -> list:
    """Every ManagedCertificate (any Domain, or none) whose lineage resolves
    to the same directory as ``path``."""
    import os
    real = os.path.realpath(str(path or ""))
    return [c for c in ManagedCertificate.query.all()
            if c.id != exclude_cert_id and c.certbot_lineage
            and os.path.realpath(c.certbot_lineage) == real]


def lineage_owner_conflict(path: str, domain_id, *, exclude_cert_id=None):
    """Another ManagedCertificate on the same lineage that is NOT
    ``domain_id``'s — another Domain's, or one with no Domain (never two
    rows of different owners on one lineage) — or None."""
    for other in lineage_rows(path, exclude_cert_id=exclude_cert_id):
        if other.domain_id is None or other.domain_id != domain_id:
            return other
    return None


def lineage_refusal(cert, domain_id) -> str | None:
    """Why ``cert`` may NOT be deployed for ``domain_id`` — None when it may.

    Rule (applied at push time and by the renewal webhook, so rows tracked
    before the sweep and stale queue rows are covered too): the certificate
    is that Domain's or has no Domain (legacy, host-level); its lineage is a
    direct child of a FlexEdge certificate store; no certificate of another
    Domain points at the same lineage. The per-Domain FQDN allowlist is NOT
    applied here — it governs NEW tracking only (webapp/tls_manager.py), so
    certificates a Domain already tracks keep deploying."""
    if cert is None:
        return "certificate not found"
    if cert.domain_id is not None and cert.domain_id != domain_id:
        return "the certificate belongs to another Domain"
    if not lineage_in_store(cert.certbot_lineage):
        return "the certificate's lineage is outside FlexEdge's certificate stores"
    if lineage_owner_conflict(cert.certbot_lineage, domain_id,
                              exclude_cert_id=cert.id) is not None:
        return "the certificate's lineage is tracked by another Domain"
    return None


def run_deployment(deployment_id: int, action: str = "deploy") -> DeployResult:
    """Execute a deployment by ID; persist the result."""
    dep = db.session.get(TLSDeployment, deployment_id)  # domain-scope: webhook (bearer), cross-Domain by design
    if not dep:
        return DeployResult(error="Deployment not found")
    cert = db.session.get(ManagedCertificate, dep.certificate_id)  # domain-scope: lineage_refusal below
    if not cert:
        return DeployResult(error="Certificate not found")
    why = deployment_refusal(dep) or lineage_refusal(cert, dep.domain_id)
    if why:
        logger.warning("run_deployment(%s): refused — %s", deployment_id, why)
        return DeployResult(error=f"Refused: {why}")

    smc_cfg = _smc_cfg_for_deployment(dep)
    fullchain = f"{cert.certbot_lineage}/fullchain.pem"
    privkey = f"{cert.certbot_lineage}/privkey.pem"

    result = execute_deployment(dep, smc_cfg, fullchain, privkey)

    dep.last_deployed_at = datetime.now(timezone.utc)
    dep.last_status = "deployed" if result.success else "failed"
    dep.last_error = result.error
    dep.tls_credential_name = result.tls_credential_name
    dep.host_public_name = result.host_public_name
    dep.host_private_name = result.host_private_name
    dep.policy_rule_name = result.policy_rule_name
    dep.policy_section_name = result.policy_section_name

    db.session.add(TLSDeploymentLog(
        deployment_id=dep.id, action=action,
        status="success" if result.success else "failed",
        details=str(result.steps),
    ))
    db.session.commit()
    return result
