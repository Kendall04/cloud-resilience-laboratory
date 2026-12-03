"""WP2A closed target source and fixed Terraform wiring. No HCL interpretation.

Only the reviewed templates below are TARGET mechanisms. WP7 retires the legacy
configuration paths; immutable text data preserves extraction/provenance only.
"""
import hashlib
import json
import os
from pathlib import Path
import re

from contracts import load_json
from evaluator import Unsupported
import bundles
import compute
import ownership
import ordinary
import internal
import wp4d
import wp5
import wp6
import retired

# Native SQL includes the management network, launch recipe, snapshot policy, TLS and backup storage.
# Older protected packages keep their original source projection.
NATIVE_SQL_STORAGE = {
    "terraform/modules/target/dev/global/sql-management-network.tf": "9898924757fd8db076dfa98a2a1c2e765098414c8dff466cea8476dfe8e90a19",
    "terraform/modules/target/dev/data/ordinary-locals.tf": "9d080ed0e43619c51362a9e68190821268a5c3e1dd6000cfa027a3831d8364bd",
    "terraform/modules/target/dev/data/ordinary-main.tf": "0d0b4cd02b555ac46216a7a12d6bcea2a8a4a3e1a3e00fdd5c0a42c2230882c4",
    "terraform/modules/target/dev/data/ordinary-outputs.tf": "86d0687502b5e1bca415659c3d2c357448447640b38b5bd09208b01cb0172e51",
    "terraform/modules/target/dev/data/ordinary-variables.tf": "1bb4a59f98a71c2bb3561ac516396ea1a0ba5944bea9ccfc45f323f89fac0429",
    "terraform/infra/security/sql-snapshot-policy.tf": "ec4610d4c30247a6448c90b1c170d60345d817940d35b16ea8eb04259e56a349",
    "terraform/infra/security/sql-snapshot-role.tf": "8c0fb333dc98ea7ccb740c21a0675b7a57faf98ead93befb3908b03895edd567",
    "terraform/infra/security/sql-tls.tf": "73614f95b319fdb3a48235eee4ed3f40bed605d113782bba801a9a1c9691e339",
    "terraform/infra/security/sql-backup-storage.tf": "6c4f971ed1e0470f0ad09974d2493d3febc9c6913f664e774cc51e11f5153354",
}


def native_sql_storage():
    sources = {}
    for path, digest in NATIVE_SQL_STORAGE.items():
        raw = (ordinary.ROOT / path).read_bytes().replace(b"\r\n", b"\n")
        require(hashlib.sha256(raw).hexdigest() == digest, "reviewed SQL launch/storage source drift " + path)
        sources[path] = raw.decode("utf-8")
    return sources


SUPPORT_FILES = {**{k:v for k,v in ownership.RECOVERY_SOURCES.items() if not k.endswith(".tf")}, "terraform/infra/data/user_data.sh": "a1f2092473c3608535f412747d926c687ec0ae02a8ebda7711e9eeb5ba644a80"}

SUPPORT_FILES.update({retired.archived(k): v for k,v in json.loads((ordinary.ROOT / retired.MANIFEST).read_text())["sources"].items()})

# Exact runtime inputs are copied by existing disposable fixtures.
SUPPORT_FILES.update({
    "terraform/infra/security/sql-tls.ssm.json": "0a01bc84d6357d02d30c549121371cdb8ac744f207642b9e86b996d9f2ed875e",
    "ci/schemas/e1-build-attempt.schema.json": "359750f4c2ab7fe25b56b9d314c961bee5f5f144b29fefbbfbae44f4a3193173",
    "ci/schemas/e1-qualification.schema.json": "79ba84dfa4bd8ca5ce4955bc4a97a888cc79a28a06c8eee43063319508a8d8d0",
    "ci/schemas/release-manifest.schema.json": "d2ea7d5d27e257bc68b242c1f15518384445e41fd8ce82fac122934f2a0d5ebf",
    "scripts/build_supervision/entrypoint.py": "eab168fddef33d9591f5d6da3d3ada819cf0c2a28cbe4f75c3584bcc0ef1e3e5",
    "scripts/build_supervision/supervisor.py": "7db623777616a0fa2215329e272dd924223c577c8d3939aeb915db2e2245a88b",
    "scripts/qualification/finalizer.py": "229fa9a394169538f9158b4f1d3e8d5d4e15a0c21819ed90ac33a85eba4c7098"
})

# Explicit WP3C runtime support pins; no executable glob admission.
SUPPORT_FILES.update({'scripts/internal_release/e1_contract.py': 'b4d180433b46fbc5964e0b6e852561aae76e192bb234479eb6ee09f4f61deb63', 'scripts/internal_release/exchange.py': '73bc723bf782e9606782ec825157622e42cc7c286eb13ac1a01bdf39c3adda4d', 'scripts/internal_release/publisher.py': 'c36be673645092b6f003a4678c755089625a82838fa9566683c831f8ecacb64d', 'scripts/internal_release/workers.py': 'dd7914cb541957eb85bb3a8842684548d11a1adc1ad1e030d265f97c1b7915e0', 'scripts/internal_release/adapters.py': '03d723c40fdd5afb99a25e44a302bcb9357e6acfd3bc18c464107ba0c51d15fc', 'scripts/internal_release/services.py': 'f5ed39fc14a8aa6814e619f16b48629fac065e39094985447e60ff7ca30fc2ca', 'scripts/internal_release/runtime.py': '7d6777fa76ec0aa8b1a115b3bb620f430b723a8691f10b96e852934528cfa6e8', 'scripts/internal_release/worker.py': 'c5f2bf370675cb84ae45a6458bbcda10a7dcd7accbf3cffd2c6d3e3d04a32d11'})

# Existing WP2 disposable fixtures must copy the new package inputs. The fixed
# package digests in authority.json still detect any changed source bytes.
SUPPORT_FILES.update({name: hashlib.sha256((wp4d.ROOT / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                      for name in set().union(*(wp4d.package_sources(key) for key in wp4d.RESERVED))})
SUPPORT_FILES.update({name: sha for name in wp5.SOURCES for sha in
                     [hashlib.sha256((wp5.ROOT/name).read_bytes().replace(b'\r\n',b'\n')).hexdigest()]})

SUPPORT_FILES.update({name: sha for name in wp6.SOURCES for sha in
                     [hashlib.sha256((wp6.ROOT/name).read_bytes().replace(b'\r\n',b'\n')).hexdigest()]})

BASELINE = "c8e880b552b5782e9bca94891b75a71b45ddc113"
AUTHORITY = "terraform/infra/security/authority.json"
LEGACY = "ci/authority/target/legacy-sources.json"
LEGACY_DIGEST = "e482209999514d81002df2c3aa3892b5b8d9edd8db43126ea9781a9e7f08c025"
CATEGORIES = {"SECURITY_ROOT_OWNED", "ORDINARY_LIFECYCLE_OWNED",
              "HIGH_RISK_LIFECYCLE_OWNED", "DELIVERY_CONTROLLER_OWNED",
              "RECOVERY_CONTROLLER_OWNED", "EXTERNAL_GOVERNANCE", "UNVERIFIED"}
PROTECTED = {"oidc", "request_identities", "workload_iam", "recovery_iam",
             "controller_iam", "permissions_boundaries", "kms_authority",
             "secret_metadata_and_policy", "artifact_and_evidence_protection",
             "shared_ecr_security", "controller_code_and_configuration",
             "security_state_and_lock"}
REQUESTS = {"plan-dev", "plan-prod", "infra-dev", "infra-prod",
            "infra-high-risk-dev", "infra-high-risk-prod", "release",
            "deploy-dev", "promote-prod", "emergency-dev", "emergency-prod"}
INTERFACES = {"workload_role_arns", "recovery_role_arns", "kms_key_arns",
              "secret_metadata_arns", "artifact_and_evidence_ids",
              "shared_ecr_ids", "qualified_controller_endpoints"}


def require(condition, reason):
    if not condition:
        raise Unsupported("WP2A_SOURCE_ADMISSION_FAILURE: " + reason)


def sha(raw):
    return hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()


def keys(value, expected, label):
    require(isinstance(value, dict) and set(value) == set(expected), label + " closed fields")


def load_authority(root):
    doc = load_json((Path(root) / AUTHORITY).read_text())
    keys(doc, {"format_version", "classification", "stage", "security_admin",
               "backend", "ownership", "request_identities", "policies",
               "governance", "interfaces", "control_bundles", "controller_compute", "ownership_closure", "internal_release", "wp4d", "wp5", "wp6"}, "authority")
    require(doc["format_version"] == 1 and doc["classification"] == "TARGET_REQUIREMENT"
            and doc["stage"] == "E1_WP2A_PROTECTED_SECURITY_ROOT_FOUNDATION", "stage")
    admin = doc["security_admin"]
    keys(admin, {"owner", "authentication", "created_by_this_root", "verification"}, "admin")
    require(admin == {"owner": "SECURITY_ROOT_OWNED", "authentication": "SEPARATELY_HELD_HUMAN_AUTHORITY",
                      "created_by_this_root": False, "verification": "UNVERIFIED"}, "external admin boundary")
    backend = doc["backend"]
    keys(backend, {"owner", "bootstrap", "bucket_input", "region_input", "key",
                   "encrypt", "use_lockfile", "ordinary_access", "prerequisites"}, "backend")
    require(backend["owner"] == "SECURITY_ROOT_OWNED" and backend["bootstrap"] == "EXTERNAL_ADMIN_PRECONDITION"
            and backend["ordinary_access"] == "NONE" and backend["encrypt"] is True
            and backend["use_lockfile"] is True and backend["key"] == "e1/security/terraform.tfstate"
            and backend["bucket_input"] == "E1_SECURITY_STATE_BUCKET"
            and backend["region_input"] == "E1_SECURITY_STATE_REGION", "backend ownership/selection")
    require(backend["prerequisites"] == ["DEDICATED_ADMIN_ONLY_BUCKET", "VERSIONING", "PUBLIC_ACCESS_BLOCK",
            "TLS_ONLY", "ADMIN_ONLY_STATE_AND_LOCK_ACCESS", "NO_ORDINARY_REMOTE_STATE_READ"], "backend prerequisites")
    own = doc["ownership"]
    keys(own, {"categories", "protected_classes", "operational_classes"}, "ownership")
    require(isinstance(own["categories"], list) and len(own["categories"]) == len(CATEGORIES)
            and set(own["categories"]) == CATEGORIES, "owner categories")
    keys(own["protected_classes"], PROTECTED, "protected classes")
    for name, item in own["protected_classes"].items():
        keys(item, {"owner", "implementation"}, name)
        require(item["owner"] == "SECURITY_ROOT_OWNED", "ordinary ownership of " + name)
        implementation = ("WP2A_DECLARED_INERT" if name == "request_identities" else
                          "WP2C_INERT_COMPUTE_FOUNDATION" if name in {"controller_iam", "controller_code_and_configuration"}
                          else "WP2B_BUNDLE_FOUNDATION_ONLY" if name == "artifact_and_evidence_protection"
                          else "WP2D_EXTRACTED_DECLARATIONS" if name in {"kms_authority", "oidc", "recovery_iam", "secret_metadata_and_policy", "shared_ecr_security", "workload_iam"}
                          else "DEFERRED")
        require(item["implementation"] == implementation, name + " implementation")
    expected_owners = {"network_and_platform_skeletons": "ORDINARY_LIFECYCLE_OWNED",
                       "data_and_apps_skeletons": "HIGH_RISK_LIFECYCLE_OWNED",
                       "normal_revision_count_and_forwarding": "DELIVERY_CONTROLLER_OWNED",
                       "existing_color_restore_and_bounded_repair": "RECOVERY_CONTROLLER_OWNED",
                       "github_protections": "EXTERNAL_GOVERNANCE", "live_account_conformance": "UNVERIFIED"}
    require(own["operational_classes"] == expected_owners, "operational ownership contract")
    keys(doc["request_identities"], REQUESTS, "request identities")
    names, contexts = set(), set()
    for ident, role in doc["request_identities"].items():
        keys(role, {"name", "owner", "stage", "environment", "oidc_expectation"}, ident)
        require(role["name"] == "e1-request-" + ident and role["name"] not in names, "unique protected name")
        names.add(role["name"])
        require(role["owner"] == "SECURITY_ROOT_OWNED" and role["stage"] == "INERT", "inert owner")
        require(role["environment"] == ("neutral" if ident == "release" else ident.rsplit("-", 1)[1]), "environment")
        oidc = role["oidc_expectation"]
        keys(oidc, {"context", "job_workflow_ref", "commit", "verification"}, "OIDC expectation")
        context = "e1-" + {"deploy-dev": "dev-deploy", "promote-prod": "prod-promote",
                           "emergency-dev": "dev-emergency", "emergency-prod": "prod-emergency"}.get(ident, ident)
        require(oidc["context"] == context and context not in contexts, "exact responsibility context")
        contexts.add(context)
        require(oidc["job_workflow_ref"] == "Kendall04/terragrunt_demo/.github/workflows/" + context + ".yml"
                and oidc["commit"] is None and oidc["verification"] == "UNVERIFIED", "unbound future pinned job")
    governance = doc["governance"]
    require(governance == {"owner": "EXTERNAL_GOVERNANCE", "verification": "UNVERIFIED",
                          "include_claim_keys": ["repo", "context", "job_workflow_ref"],
                          "oidc_cutover": "NOT_IMPLEMENTED"}, "external governance")
    keys(doc["interfaces"], INTERFACES, "protected interfaces")
    for item in doc["interfaces"].values():
        require(item == {"owner": "SECURITY_ROOT_OWNED", "status": "UNAVAILABLE",
                         "transport": "ADMIN_PUBLISHED_ARN_ID_RECORD", "secret_values": False,
                         "security_state_access": False}, "future sanitized interface")
    keys(doc["policies"], {"inert_trust", "inert_permissions"}, "policies")
    for kind, policy in doc["policies"].items():
        keys(policy, {"Version", "Statement"}, "policy")
        require(policy["Version"] == "2012-10-17" and isinstance(policy["Statement"], list)
                and len(policy["Statement"]) == 1, "one inert statement")
        statement = policy["Statement"][0]
        keys(statement, {"Effect", "Action", "Principal" if kind == "inert_trust" else "Resource"}, "statement")
        require(statement["Effect"] == "Deny", "no operational Allow in WP2A")
        if kind == "inert_trust":
            require(statement["Action"] == "sts:AssumeRole" and
                    statement["Principal"] == {"AWS": "${security_admin_principal_arn}"}, "disabled trust")
        else:
            require(statement["Action"] == "*" and statement["Resource"] == "*", "deny-only operational ceiling")
    # templatefile may interpolate exactly this one admin identity, nowhere else.
    encoded = json.dumps(doc)
    require(encoded.count("${") == 1 and "%{" not in encoded and "$${" not in encoded, "unadmitted template mechanism")
    bundles.validate_catalog(root, doc)
    compute.validate_compute(root, doc)
    ownership.validate_publications(doc)
    internal.validate(root, doc)
    wp4d.validate(root, doc)
    wp5.validate(root, doc)
    wp6.validate(root, doc)
    return doc


def expression(text):
    return "${" + text + "}"


def security_provider_lock(root):
    """Retain the historical AWS block; add its authenticated Windows package h1.

    Terraform 1.13.4 providers lock (windows_amd64/linux_amd64) verifies the
    HashiCorp signature. The same Windows h1 has a versioned provenance receipt
    in operations/sql-backup/recovery/provider-origin-verification.json.
    """
    historical = retired.source(root, 'terraform/live/dev/shared/.terraform.lock.hcl').read_text().split(
        'provider "registry.terraform.io/hashicorp/tls"', 1)[0].rstrip() + '\n'
    linux = '    "h1:edXOJWE4ORX8Fm+dpVpICzMZJat4AX0VRCAy/xkcOc0=",\n'
    windows = '    "h1:H3mU/7URhP0uCRGK8jeQRKxx2XFzEqLiOq/L2Bbiaxs=",\n'
    require(historical.count(linux) == 1 and windows not in historical,
            'historical security provider lock drift')
    return historical.replace(linux, windows + linux)


SQL_SECURITY_ROOT = "terraform/infra/security/"
SQL_RECOVERY_IAC = {
    "sql-coordinator-monitoring.tf": "eb7d8368ad5b4d2bb2126ae365d5ba220681a677e60c58c3eb965d4d72795c0d",
    "sql-lifecycle.tf": "2de3fd4287046c863c3becf8c8978739d8157f48bf6a7289a2b17b3821d315ed",
    "sql-incident-detection.tf": "3d1783a7eec0b7650eded8d193aa163561608c5e05b5f104d171222334d69547",
    "sql-incident-coordinator.tf": "b5167606e590e5cb33d0b2aa6d12ed5342138bdb0f130d7755914d46fc3fc5bb",
    "sql-service-recovery.tf": "d807dd47d1b9fc822e6fcd75de7bb8b637f7103127e9baf2a357aa0be0f1da5a",
    "sql-replacement.tf": "5dff549273d8525ffec331ca90cf5de3655e468a6c69c133e145c20476ee1c78",
    "sql-promotion.tf": "e49d8fb2d7dc3cd9c2df6175715abbf7dfe84ef3d1aa007d289c825aee95ce1f",
}
SQL_RECOVERY_PAYLOADS = {
    SQL_SECURITY_ROOT + "sql-host-observation.py": "29bbbf46733f9f931df70cacedf51c790c5900981fe12677f8b52f9b5a15517c",
    SQL_SECURITY_ROOT + "sql-host-service-start.py": "9d833879b872d24026435b545d3e118a638babe05b655615fdaa0c0c6eb73242",
    SQL_SECURITY_ROOT + "sql-host-reboot.py": "e9a3ab826b6378c8c09405a0558202bc5acbca02378864178d51f9bfbdcc6cb0",
    SQL_SECURITY_ROOT + "sql-incident-coordinator.asl.json.tftpl": "8b8556790de747a495815f4afaa7b3f2b34a1af2180285ab7832cac3dab61bca",
}
SUPPORT_FILES.update(SQL_RECOVERY_PAYLOADS)


def sql_recovery_configuration(root):
    configuration = {}
    for filename, expected in SQL_RECOVERY_IAC.items():
        source = SQL_SECURITY_ROOT + filename
        raw = (root / source).read_bytes().replace(b"\r\n", b"\n")
        require(sha(raw) == expected, "SQL recovery configuration drift " + filename)
        configuration[source] = raw.decode("utf-8")
    return configuration


def wiring(doc):
    """Single fixed generator for target plumbing; IAM truth stays in authority.json."""
    root = {
        "terraform": {"required_version": ">= 1.10.0, < 2.0.0", "backend": {"s3": {
            key: doc["backend"][key] for key in ("key", "encrypt", "use_lockfile")}},
                      "required_providers": {"aws": {"source": "hashicorp/aws", "version": "~> 5.50"}}},
        "variable": {
            "aws_account_id": {"type": "string", "nullable": False, "validation": {
                "condition": expression('can(regex("^[0-9]{12}$", var.aws_account_id))'), "error_message": "Supply the admin-selected account ID."}},
            "aws_region": {"type": "string", "nullable": False, "validation": {
                "condition": expression('can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", var.aws_region))'), "error_message": "Supply the admin-selected AWS region."}},
            "security_admin_principal_arn": {"type": "string", "nullable": False, "validation": {
                "condition": expression('can(regex("^arn:aws:iam::[0-9]{12}:(role|user)/[A-Za-z0-9+=,.@_/-]+$", var.security_admin_principal_arn)) && split(":", var.security_admin_principal_arn)[4] == var.aws_account_id'),
                "error_message": "Supply an existing separately held IAM admin principal in the selected account, never root/session/requester credentials."}}},
        "provider": {"aws": {"region": expression("var.aws_region"), "allowed_account_ids": [expression("var.aws_account_id")]}},
        "locals": {"authority": expression('jsondecode(templatefile("${path.module}/authority.json", { security_admin_principal_arn = var.security_admin_principal_arn }))')},
        "module": {"request_identities": {"source": "./modules/request_identities", "authority": expression("local.authority")}},
        "output": {
            "foundation": {"value": {"stage": expression("local.authority.stage"), "authority_sha256": expression('filesha256("${path.module}/authority.json")'),
                                       "target_accepted": False, "request_role_arns": expression("module.request_identities.role_arns")}},
            "protected_interface_contract": {"value": expression("local.authority.interfaces"),
                                             "description": "Reserved ARN/ID-only publication interfaces; unavailable until later slices. Do not give consumers remote-state access."}}}
    child = {
        "terraform": {"required_providers": {"aws": {"source": "hashicorp/aws", "version": "~> 5.50"}}},
        "variable": {"authority": {"type": "any", "description": "Only the closed security-root authority source may call this module."}},
        "resource": {
            "aws_iam_role": {"request": {"for_each": expression("var.authority.request_identities"),
                "name": expression("each.value.name"), "assume_role_policy": expression("jsonencode(var.authority.policies.inert_trust)"),
                "description": "WP2A inert request identity; no OIDC acquisition or operational grant.",
                "tags": {"E1Owner": expression("each.value.owner"), "E1Stage": expression("each.value.stage")}}},
            "aws_iam_role_policy": {"inert": {"for_each": expression("var.authority.request_identities"), "name": "wp2a-inert",
                "role": expression("aws_iam_role.request[each.key].id"), "policy": expression("jsonencode(var.authority.policies.inert_permissions)")}}},
        "output": {"role_arns": {"value": expression("{ for key, role in aws_iam_role.request : key => role.arn }")}}}
    root["module"]["control_bundle_storage"] = {
        "source": "./modules/control_bundle_storage", "catalog": expression("local.authority.control_bundles"),
        "account_id": expression("var.aws_account_id"), "region": expression("var.aws_region"),
        "admin_arn": expression("var.security_admin_principal_arn")}
    root["output"]["control_bundle_reservation"] = {"value": expression("module.control_bundle_storage.reservation"),
        "description": "TARGET reservation only; no installed bundle, consumer read grant or operational controller."}
    root["module"]["controller_compute"] = {
        "source": "./modules/controller_compute", "authority": expression("local.authority"),
        "account_id": expression("var.aws_account_id"), "region": expression("var.aws_region"),
        "admin_arn": expression("var.security_admin_principal_arn"),
        "installations": expression("local.authority.internal_release.installations"),
        "runtime_approvals": expression("local.authority.internal_release.runtime_approvals"),
        "wp4d_installations": expression("local.authority.wp4d.installations"),
        "wp4d_runtime_approvals": expression("local.authority.wp4d.runtime_approvals"),
        "wp4d_environment_bindings": expression("local.authority.wp4d.environment_bindings")}
    root["output"]["controller_compute_foundation"] = {
        "value": expression("module.controller_compute.foundation"),
        "description": "TARGET compute declarations only; zero Lambda/CodeBuild instances, no invocation authorization."}
    root["module"]["protected_resources"] = {"source": "./modules/protected_resources", "account_id": expression("var.aws_account_id"), "region": expression("var.aws_region")}
    root['variable']['dev_sql_migrator_metadata'] = {'type': 'bool', 'default': False, 'nullable': False}
    root['module']['protected_resources']['dev_sql_migrator_metadata'] = expression('var.dev_sql_migrator_metadata')
    root['output']['dev_sql_migrator_secret_arn'] = {
        'value': expression('module.protected_resources.dev_sql_migrator_secret_arn'),
        'description': 'Metadata ARN only. Secret value and exact SQL-host read access need separate administrative approval.'}
    root["output"]["protected_output_candidates"] = {"value": expression("module.protected_resources.protected_output_candidates")}
    root["output"]["protected_dev_output_candidates"] = {"value": expression("module.protected_resources.protected_dev_output_candidates")}
    compute_module = compute.wiring()
    wp4d.extend(compute_module)
    wp5.extend(compute_module)
    for name in ('dev_nat_inhibited', 'dev_delivery_inhibited', 'dev_delivery_preservation_approval_sha256',
                 'dev_nat_preservation_approval_sha256', 'wp3_preservation_approval_sha256'):
        root['variable'][name] = dict(compute_module['variable'][name])
        root['module']['controller_compute'][name] = expression('var.' + name)
    for key in ('installations','runtime_approvals','environment_bindings'):
        root['module']['controller_compute']['wp5_'+key]=expression('local.authority.wp5.'+key)
    compute_module["locals"]["evidence_bucket"] = expression('"' + doc["ownership_closure"]["resources"]["neutral/artifacts"]["name"] + '${var.account_id}"')
    root["output"]["internal_release"] = {"value": expression("module.controller_compute.internal_release")}
    root["output"]["wp4d"] = {"value": expression("module.controller_compute.wp4d")}
    root['output']['wp5']={'value':expression('module.controller_compute.wp5')}
    root["module"]["control_bundle_storage"]["runtime_readers"] = expression("merge(module.controller_compute.internal_release.bundle_readers, module.controller_compute.wp4d.bundle_readers, module.controller_compute.wp5.bundle_readers)")
    ordinary_wiring = ordinary.wiring(doc)
    # WP4A's accepted target-group identity must be creatable by the extracted
    # greenfield skeleton. Legacy files remain pinned for WP7 retirement.
    for env in ("dev", "prod"):
        path = "terraform/modules/target/" + env + "/global/modules/alb/target_group.tf"
        for color in ("blue", "green"):
            ordinary_wiring[path] = ordinary_wiring[path].replace(
                '${var.name}-' + color + '-tg', 'demo-' + env + '-' + color)
    targets={**ordinary_wiring,**ownership.consumer_wiring(doc),**wp5.configuration(doc)}
    wp5.target_overlay(targets)
    ordinary.sql_coordinator_alerts(targets)
    root['module']['lifecycle_foundations']={'source':'./modules/lifecycle_foundations','account_id':expression('var.aws_account_id'),
        'region':expression('var.aws_region'),'admin_arn':expression('var.security_admin_principal_arn'),
        'nat_launch_inputs':expression('local.authority.wp5.nat_launch_inputs'),'dev_operator_arn':expression('var.dev_operator_arn')}
    root['variable']['dev_operator_arn']={'type':'string','default':None,'nullable':True}
    root['module']['controller_compute']['dev_operator_arn']=expression('var.dev_operator_arn')
    # Explicit DEV NAT installation inputs are available only to the separately
    # authenticated security administrator. Default source maps remain inert;
    # receipts/readbacks and existing WP4D gates still control materialization.
    root['variable']['dev_nat_launch_inputs']={'type':'any','default':{},'validation':{
        'condition':expression('alltrue([for key,value in var.dev_nat_launch_inputs: contains(["dev/a","dev/b"],key) && value.environment=="dev" && value.account==var.aws_account_id && value.region==var.aws_region])'),
        'error_message':'Only exact-account DEV NAT network bindings are permitted.'}}
    root['module']['lifecycle_foundations']['nat_launch_inputs']=expression('merge(local.authority.wp5.nat_launch_inputs,var.dev_nat_launch_inputs)')
    for field in ('installations','runtime_approvals'):
        name='dev_nat_'+field
        root['variable'][name]={'type':'any','default':{},'validation':{
            'condition':expression('alltrue([for key,value in var.'+name+': contains(["nat-recovery/nat-dev/assign_eip","nat-recovery/nat-dev/change_rt","nat-recovery/nat-dev/disable_sdc"],key)])'),
            'error_message':'Only the three original DEV NAT duties may be installed.'}}
        root['module']['controller_compute']['wp4d_'+field]=expression('merge(local.authority.wp4d.'+field+',var.'+name+')')
    root['variable']['dev_nat_network_binding']={'type':'any','default':None,'nullable':True,'validation':{
        'condition':expression('var.dev_nat_network_binding==null ? true : try(var.dev_nat_network_binding.schema=="E1_WP4D_PROTECTED_NAT_NETWORK_V1" && var.dev_nat_network_binding.environment=="dev" && var.dev_nat_network_binding.account==var.aws_account_id && var.dev_nat_network_binding.region==var.aws_region,false)'),
        'error_message':'Only the original DEV NAT network installation is supported.'}}
    root['module']['controller_compute']['wp4d_environment_bindings']=expression('merge(local.authority.wp4d.environment_bindings,jsondecode(var.dev_nat_network_binding==null ? "{}" : jsonencode({dev=var.dev_nat_network_binding})))')

    # Explicit limited installation mode: the default full protected root is
    # unchanged. A DEV trial must not materialize inert WP5/PROD reservations
    # merely because a shared Terraform collection is referenced by a Lambda.
    root['variable']['dev_cicd_installation_only']={'type':'bool','default':False}
    root['module']['protected_resources']['dev_cicd_installation_only']=expression('var.dev_cicd_installation_only')
    root['module']['controller_compute']['dev_cicd_installation_only']=expression('var.dev_cicd_installation_only')
    compute_module['variable']['dev_cicd_installation_only']={'type':'bool','default':False}
    # These four local declaration receipts have no instances in the installed
    # state. Keep their original addresses in full mode; omit only reservations.
    compute_module['resource']['terraform_data']['declaration']['for_each']=expression('var.dev_cicd_installation_only ? {} : local.nodes')
    compute_module['output']['foundation']['precondition']=dict(
        compute_module['resource']['terraform_data']['declaration']['lifecycle']['precondition'])
    compute_module['locals']['wp5_repository_reservations']=compute_module['locals']['wp5_repositories']
    compute_module['locals']['wp5_repositories']=expression('{for key,v in local.wp5_repository_reservations:key=>v if !var.dev_cicd_installation_only}')
    compute_module['locals']['nodes']=expression('{ for key, n in var.authority.controller_compute.nodes : key => merge(n, { bundle = var.authority.control_bundles.consumer_references[n.bundle_binding] }) if !var.dev_cicd_installation_only || contains(["request-gateway/release","build/release","request-gateway/deploy-dev","normal-delivery/deploy-dev"],key) }')
    compute_module['locals']['wp4d_buckets']=expression('{for env in ["dev","prod"]:env=>"e1-wp4-${env}-${var.account_id}-${var.region}" if !var.dev_cicd_installation_only || env=="dev"}')

    # Separately authenticated security-admin installation ports for the existing
    # neutral WP3 and three DEV delivery responsibilities only. No WP5/PROD.
    for field in ('installations','runtime_approvals'):
        name='wp3_'+field
        allowed=['request-gateway/release','build/release','qualification-finalizer/qualification','status/status-neutral']
        if field=='runtime_approvals':allowed += ['payload/dotnet','payload/image','payload/probe']
        root['variable'][name]={'type':'any','default':{},'validation':{
            'condition':expression('alltrue([for key,value in var.'+name+': contains('+json.dumps(allowed)+',key)])'),
            'error_message':'Only existing neutral WP3 responsibilities may be installed.'}}
        root['module']['controller_compute'][field]=expression('merge(local.authority.internal_release.'+field+',var.'+name+')')
        name='dev_delivery_'+field
        allowed=['request-gateway/deploy-dev','normal-delivery/deploy-dev','cleanup-recovery/cleanup-dev']
        root['variable'][name]={'type':'any','default':{},'validation':{
            'condition':expression('alltrue([for key,value in var.'+name+': contains('+json.dumps(allowed)+',key)])'),
            'error_message':'Only the three original WP4 DEV delivery responsibilities may be installed.'}}
        root['module']['controller_compute']['wp4d_'+field]=expression('merge(local.authority.wp4d.'+field+',var.dev_nat_'+field+',var.'+name+')')
    root['variable']['dev_delivery_binding']={'type':'any','default':None,'nullable':True,'validation':{
        'condition':expression('var.dev_delivery_binding==null ? true : try(var.dev_delivery_binding.schema=="E1_WP4D_PROTECTED_ENVIRONMENT_V1" && var.dev_delivery_binding.environment=="dev" && var.dev_delivery_binding.account==var.aws_account_id && var.dev_delivery_binding.region==var.aws_region && var.dev_delivery_binding.repository=="demo-shared-demo-ms",false)'),
        'error_message':'Only exact-account DEV delivery with the neutral qualified repository is supported.'}}
    root['module']['controller_compute']['dev_delivery_binding']=expression('var.dev_delivery_binding')
    root['variable']['dev_delivery_contract']={"type":"string","default":"V1","nullable":False,"validation":{"condition":expression('contains(["V1","SQL_RESTORE_NO_MIGRATIONS_V2"],var.dev_delivery_contract)'),"error_message":"Only protected V1 or DEV SQL recovery V2 is supported."}}
    root['module']['controller_compute']['dev_delivery_contract']=expression('var.dev_delivery_contract')
    root['variable']['wp3_dev_sql_lab_release']={'type':'any','default':None,'nullable':True}
    root['module']['controller_compute']['wp3_dev_sql_lab_release']=expression('var.wp3_dev_sql_lab_release')
    root['variable']['wp3_dev_release_enabled']={'type':'bool','default':False,'nullable':False}
    root['module']['controller_compute']['wp3_dev_release_enabled']=expression('var.wp3_dev_release_enabled')

    foundations=wp5.foundations()
    foundations['variable']['dev_cicd_installation_only']={'type':'bool','default':False}
    root['module']['lifecycle_foundations']['dev_cicd_installation_only']=expression('var.dev_cicd_installation_only')
    foundations['resource']['aws_s3_bucket']['state']['for_each']=expression('toset(var.dev_cicd_installation_only ? ["dev"] : ["dev","prod"])')
    wp6.extend(root,child,compute_module,foundations,doc)
    # The same limited DEV installation must not create any other request role.
    root['module']['request_identities']['dev_cicd_installation_only']=expression('var.dev_cicd_installation_only')
    child['variable']['dev_cicd_installation_only']={'type':'bool','default':False}
    child['resource']['aws_iam_role']['request']['for_each']=expression('{for key,v in var.authority.request_identities:key=>v if !var.dev_cicd_installation_only || contains(["release","deploy-dev"],key)}')
    child['resource']['aws_iam_role_policy']['inert']['for_each']=expression('{for key,v in var.authority.request_identities:key=>v if !contains(keys(local.wp6_active),key) && (!var.dev_cicd_installation_only || contains(["release","deploy-dev"],key))}')
    sql_writer_authority = {
        "terraform/modules/target/dev/data/sql-writer-authority.tf.json": {
            "variable": {"sql_runtime_retired": {
                "description": "Disable table deletion protection only after the exact DEV runtime retirement is verified.",
                "type": "bool", "default": False, "nullable": False,
            }},
            "resource": {"aws_dynamodb_table": {"sql_writer_authority": {
                "name": "${local.name}-sql-writer-authority",
                "billing_mode": "PAY_PER_REQUEST",
                "hash_key": "writer_key",
                "deletion_protection_enabled": expression("!var.sql_runtime_retired"),
                "depends_on": ["aws_launch_template.sql"],
                "attribute": [{"name": name, "type": "S"} for name in ("writer_key", "incident_status", "opened_at")],
                "global_secondary_index": [{
                    "name": "incident-status", "hash_key": "incident_status", "range_key": "opened_at",
                    "projection_type": "KEYS_ONLY",
                }],
                "tags": expression("local.tags"),
            }}},
            "output": {"sql_writer_authority_table_arn": {
                "description": "Registry ARN for the DEV SQL writer authority runtime.",
                "value": expression("aws_dynamodb_table.sql_writer_authority.arn"),
            }},
        },
        "terraform/infra/security/sql-writer-authority.tf.json": {
            "locals": {
                "sql_writer_authority_table_arn": (
                    "arn:aws:dynamodb:${var.aws_region}:${var.aws_account_id}:"
                    "table/demo-dev-data-sql-writer-authority"
                ),
            },
            "resource": {
                "aws_iam_policy": {"dev_sql_writer_authority": {
                    "count": expression("var.dev_cicd_installation_only ? 0 : 1"),
                    "name": "demo-dev-sql-writer-authority",
                    "description": "Conditional registry access for trusted DEV SQL writer authority runtime.",
                    "policy": expression(
                        'jsonencode({Version = "2012-10-17", Statement = [{Effect = "Allow", '
                        'Action = ["dynamodb:GetItem", "dynamodb:PutItem"], '
                        'Resource = local.sql_writer_authority_table_arn, Condition = '
                        '{"ForAllValues:StringEquals" = {"dynamodb:LeadingKeys" = ["sql-primary"]}, '
                        'Null = {"dynamodb:LeadingKeys" = "false"}}}]})'
                    ),
                    "tags": {"Project": "demo", "Environment": "dev", "ManagedBy": "terraform", "Owner": "kendall"},
                }},
                "aws_iam_role_policy": {"dev_sql_writer_authority_lifecycle": {
                    "count": expression(
                        '!var.dev_cicd_installation_only && var.dev_operator_arn == '
                        '"arn:aws:iam::${var.aws_account_id}:role/TerragruntDemoDevOperator" ? 1 : 0'
                    ),
                    "name": "demo-dev-sql-writer-table-lifecycle",
                    "role": "TerragruntDemoDevOperator",
                    "policy": expression(
                        'jsonencode({Version = "2012-10-17", Statement = [{Effect = "Allow", '
                        'Action = ["dynamodb:CreateTable", "dynamodb:DeleteTable", '
                        '"dynamodb:DescribeContinuousBackups", "dynamodb:DescribeTable", '
                        '"dynamodb:DescribeTimeToLive", "dynamodb:ListTagsOfResource", '
                        '"dynamodb:TagResource", "dynamodb:UntagResource", "dynamodb:UpdateTable"], '
                        'Resource = local.sql_writer_authority_table_arn}]})'
                    ),
                },
                "dev_sql_data_lifecycle": {
                    # The operator owns the Data layer's SQL launch template and private zone, never its records.
                    # Compact: the role's inline policies share IAM's 10,240-character aggregate quota.
                    "count": expression(
                        '!var.dev_cicd_installation_only && var.dev_operator_arn == '
                        '"arn:aws:iam::${var.aws_account_id}:role/TerragruntDemoDevOperator" ? 1 : 0'
                    ),
                    "name": "demo-dev-sql-data-lifecycle",
                    "role": "TerragruntDemoDevOperator",
                    "policy": expression(
                        'jsonencode({Version = "2012-10-17", Statement = [{Effect = "Allow", '
                        'Action = "ec2:CreateLaunchTemplate", '
                        'Resource = "arn:aws:ec2:${var.aws_region}:${var.aws_account_id}:launch-template/*", '
                        'Condition = {StringEquals = {"aws:RequestTag/Project" = "demo", '
                        '"aws:RequestTag/Environment" = "dev"}}}, {Effect = "Allow", '
                        # Tags only while creating: tagging an existing template must never qualify it for the
                        # statement below, or any project's template in the region could be taken over.
                        'Action = "ec2:CreateTags", '
                        'Resource = "arn:aws:ec2:${var.aws_region}:${var.aws_account_id}:launch-template/*", '
                        'Condition = {StringEquals = {"ec2:CreateAction" = "CreateLaunchTemplate", '
                        '"aws:RequestTag/Project" = "demo", "aws:RequestTag/Environment" = "dev"}}}, '
                        '{Effect = "Allow", '
                        'Action = ["ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate", '
                        '"ec2:DeleteLaunchTemplate*", "ec2:CreateTags", "ec2:DeleteTags"], '
                        'Resource = "arn:aws:ec2:${var.aws_region}:${var.aws_account_id}:launch-template/*", '
                        'Condition = {StringEquals = {"aws:ResourceTag/Project" = "demo", '
                        '"aws:ResourceTag/Environment" = "dev"}}}, {Effect = "Allow", '
                        'Action = ["ec2:DescribeLaunchTemplates", "route53:CreateHostedZone", "route53:GetChange"], '
                        'Resource = "*"}, {Effect = "Allow", Action = ["route53:GetHostedZone", '
                        '"route53:ListTagsForResource", "route53:ChangeTagsForResource", '
                        '"route53:UpdateHostedZoneComment", "route53:ListResourceRecordSets", '
                        '"route53:DeleteHostedZone"], Resource = "arn:aws:route53:::hostedzone/*"}]})'
                    ),
                }},
            },
            "output": {"dev_sql_writer_authority_policy_arn": {
                "description": "Policy for the trusted DEV writer authority execution role when installed.",
                "value": expression("one(aws_iam_policy.dev_sql_writer_authority[*].arn)"),
            }},
        },
    }
    return {**targets, **sql_writer_authority, **sql_recovery_configuration(ordinary.ROOT), **native_sql_storage(),
            'terraform/infra/security/modules/lifecycle_foundations/main.tf.json':foundations,
            # Only AWS is required here; preserve the historical block and add
            # the authenticated Windows package checksum for readonly init/plan.
            'terraform/infra/security/.terraform.lock.hcl':
                security_provider_lock(ordinary.ROOT),
            ownership.MODULE: ownership.wiring(doc), "terraform/infra/security/main.tf.json": root,
            "terraform/infra/security/modules/request_identities/main.tf.json": child,
            bundles.MODULE: bundles.wiring(doc["control_bundles"]),
            compute.MODULE: compute_module}


def wrapper(doc):
    # The only hook is a read-only retirement barrier before destructive execution.
    return '''# Admin-only neutral root. Backend must already be separately bootstrapped.
# Bucket/region are external partial-backend inputs; see the security root README.
terraform {
  source = "../../infra/security"

  before_hook "verify_sql_runtime_retired" {
    commands = ["destroy"]
    execute  = ["python", "${get_terragrunt_dir()}/../../../scripts/sql_recovery/check_retired.py", "--account", get_env("E1_SECURITY_ACCOUNT_ID"), "--region", get_env("E1_SECURITY_AWS_REGION"), "--allow-missing-table"]
  }
}

inputs = {
  aws_account_id               = get_env("E1_SECURITY_ACCOUNT_ID")
  aws_region                   = get_env("E1_SECURITY_AWS_REGION")
  security_admin_principal_arn = get_env("E1_SECURITY_ADMIN_PRINCIPAL_ARN")
}
'''


# Source coverage is distinct from execution authority. Only the independently
# reviewed recovery lock supplements TARGET; retired Sentinel roots are not admitted.
SUPPLEMENTAL_CATALOG = 'ci/authority/target/supplemental-iac.json'
SUPPLEMENTAL_CATALOG_SHA256 = 'c495424e068d93b469ff29011b32f287f3e7556ed4ac581f71b2c2a1c940c338'
SUPPLEMENTAL_IAC_FILES = frozenset(('operations/sql-backup/recovery/provider.lock.hcl',))
SUPPORT_FILES[SUPPLEMENTAL_CATALOG] = SUPPLEMENTAL_CATALOG_SHA256


def reviewed_supplemental_iac(root):
    def source(name):
        path=Path(root)/name
        require(not any(p.is_symlink() or getattr(p,'is_junction',lambda:False)()
                        for p in (path,*path.parents)),'linked supplemental source '+name)
        require(path.is_file(),'missing supplemental source '+name)
        return path
    raw=source(SUPPLEMENTAL_CATALOG).read_bytes()
    require(sha(raw)==SUPPLEMENTAL_CATALOG_SHA256,'supplemental catalog changed; explicit source review required')
    catalog=load_json(raw.decode('utf-8'))
    keys(catalog,{'schema','execution_authorized','meaning','files'},'supplemental catalog')
    require(catalog['schema']=='ECS_REVIEWED_SUPPLEMENTAL_IAC_V1'
            and catalog['execution_authorized'] is False,'catalog is not execution authority')
    keys(catalog['files'],SUPPLEMENTAL_IAC_FILES,'supplemental paths')
    for name,record in catalog['files'].items():
        keys(record,{'sha256_lf','introduced_by','last_changed_by','owner','classification','purpose'},'supplemental record')
        require(record['classification'] in ('RETIRED_REVIEW_INPUT','PROVIDER_LOCK_INPUT',
            'OFFLINE_MOCK_PLAN','EXPLICIT_WRAPPER','LOCAL_INTEGRATION_SOURCE'),'supplemental classification')
        require(sha(source(name).read_bytes())==record['sha256_lf'],
                'supplemental source drift '+name)
    return set(catalog['files'])


def admit_configuration_paths(root, generated):
    expected=set(generated)|{'terraform/live/security/terragrunt.hcl'}|reviewed_supplemental_iac(root)
    require(configuration_paths(root)==expected,'unadmitted/missing IaC surface')


def configuration_paths(root):
    """Closed repo IaC surface, including alternate roots and wrapper inputs.

    Cache contents aren't TARGET mechanisms. TARGET wiring is fixed/generated;
    separately cataloged review/integration source never becomes a TARGET root.
    """
    found = set()
    ignored={".git", ".terraform", ".terragrunt-cache", "node_modules", "__pycache__"}
    def fail(error): raise error
    for directory, dirs, files in os.walk(root, topdown=True, followlinks=False, onerror=fail):
        # Same ignored names as before, pruned BEFORE scandir descends into them.
        dirs[:]=sorted(name for name in dirs if name not in ignored)
        for name in dirs+sorted(files):
            if name in ignored: continue
            path=Path(directory)/name
            rel=path.relative_to(root)
            if path.is_symlink() or getattr(path,"is_junction",lambda:False)():
                raise Unsupported("WP2A_SOURCE_ADMISSION_FAILURE: linked source " + rel.as_posix())
            if name in files and (path.suffix in {".tf", ".hcl", ".tfvars"}
                    or path.name.endswith((".tf.json", ".tfvars.json"))) and path.is_file():
                found.add(rel.as_posix())
    return found


def validate_repository(root):
    root = Path(root)
    doc = load_authority(root)
    legacy_raw = (root / LEGACY).read_bytes()
    require(sha(legacy_raw) == LEGACY_DIGEST, "legacy exclusion snapshot changed; cannot admit new target authority as legacy")
    legacy = load_json(legacy_raw.decode())
    require(legacy["baseline"] == BASELINE and legacy["classification"] == "TRANSITIONAL_LEGACY_NOT_TARGET_ACCEPTED", "legacy classification")
    expected = wiring(doc)
    wrapper_path = "terraform/live/security/terragrunt.hcl"
    admit_configuration_paths(root, expected)
    for name, digest in legacy["sources"].items():
        require(not (root / name).exists() and sha(retired.source(root, name).read_bytes()) == digest, "restored/changed retired source " + name)
    for name, configuration in expected.items():
        require(((root / name).read_text() if isinstance(configuration, str) else load_json((root / name).read_text())) == configuration, "target wiring drift " + name)
    require((root / wrapper_path).read_text() == wrapper(doc), "security wrapper drift")
    # Non-IaC payloads under the protected roots are closed too.
    permitted = set(expected) | set(SUPPORT_FILES) | {AUTHORITY, "terraform/infra/security/README.md", wrapper_path, bundles.SOURCE}
    for directory in (root / "terraform/infra/security", root / "terraform/live/security", root / "terraform/modules/target"):
        for path in directory.rglob("*"):
            if path.is_file():
                require(path.relative_to(root).as_posix() in permitted, "unadmitted protected-root file")
    for name, expected_digest in SUPPORT_FILES.items():
        require((root / name).is_file() and sha((root / name).read_bytes()) == expected_digest, "protected source dependency drift " + name)
    return doc


def rendered_policies(doc, admin="arn:aws:iam::111122223333:role/SeparateHumanAdmin"):
    """One literal substitution, equivalent to the admitted templatefile operand."""
    require(bool(re.fullmatch(r"arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+", admin)), "synthetic admin identity")
    return load_json(json.dumps(doc["policies"]).replace("${security_admin_principal_arn}", admin))
