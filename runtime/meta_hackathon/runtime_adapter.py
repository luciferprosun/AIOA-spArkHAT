"""Explicit OFFLINE profile of the existing AgentRuntime and WebRuntimeService.

Uses one Core and the existing durable demo transaction adapter, never a new
authority backend. Synthetic admission is confined to this labelled profile.
LIVE bindings must be provided independently by a trusted native host.
"""
import fcntl
import hashlib
import json
import os
import stat
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from runtime.browser_agent.chrome_read_adapter import (
    ChromeReadAdapter,
    FixtureReadDriver,
)
from runtime.core_admission import (
    AdmissionError,
    Capability,
    CoreAdmission,
    LocalOwnerAssignment,
    OwnerScope,
)
from runtime.failure_boundary import RepairBoundaryError, failure_boundary
from runtime.memory_patch.persistence._guardian_native import native_producer
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.persistence.ports import TransactionRunner
from runtime.mission.warrant import CoreWarrantLedger
from runtime.providers.config import ProviderManager
from runtime.providers.meta_model_api import MODEL, MetaModelProvider

from .mission_service import MissionService

if TYPE_CHECKING:
    from .native_authority import NativeHostCompositionConfig


def __getattr__(name: str):
    if name == "NativeHostCompositionConfig":
        from .native_authority import NativeHostCompositionConfig

        return NativeHostCompositionConfig
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

ROOT = Path(__file__).resolve().parents[2]


SOURCE_FILES = (
    'runtime/meta_hackathon/native_coding.py','runtime/meta_hackathon/runtime_adapter.py', 'runtime/meta_hackathon/mission_service.py',
        'runtime/meta_hackathon/mission_read_offline.py', 'runtime/providers/meta_model_api.py',
        'runtime/browser_agent/chrome_read_adapter.py', 'runtime/core_admission.py',
        'runtime/providers/config.py', 'runtime/mission/warrant.py', 'runtime/webapp.py',
        'web/app.js', 'web/meta_mission.js', 'web/index.html', 'web/styles.css',
        'runtime/providers/meta_receipts.py', 'runtime/browser_agent/chrome_process_read.py',
        'runtime/mission/governor.py', 'runtime/providers/exact.py',
        'runtime/mission/agent_identity.py', 'runtime/mission/model_entrypoint.py',
        'runtime/providers/tool_calling.py', 'runtime/memory_patch/persistence/ports.py',
        'runtime/memory_patch/contracts/serialization.py', 'runtime/meta_hackathon/contracts.py',
        'runtime/meta_hackathon/muse_plan.py', 'runtime/meta_hackathon/network_admission.py',
        'runtime/browser_agent/offline_adapter.py', 'lab/archaioa/warrant.py',
        'lab/archaioa/authority.py', 'lab/archaioa/decision_root.py',
        'runtime/mobile_gateway/__init__.py', 'runtime/mobile_gateway/wire.py',
        'runtime/mobile_gateway/service.py', 'protocol/mobile_mission_v1.json',
        'runtime/mobile_gateway/pairing.py', 'protocol/mobile_pairing_v1.json',
        'runtime/memory_patch/audit.py', 'runtime/memory_patch/persistence/idempotency.py',
        'runtime/memory_patch/contracts/records.py', 'runtime/memory_patch/contracts/enums.py',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/Wire.kt',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/TransportIdentity.kt',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/MobileClient.kt',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/MissionViewModel.kt',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/Freshness.kt',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/MainActivity.kt',
        'clients/android/app/src/main/AndroidManifest.xml',
        'clients/android/app/src/main/res/xml/network_security_config.xml',
        'clients/android/app/src/main/res/xml/data_extraction_rules.xml')

SOURCE_FILES += ('LICENSE', 'runtime/meta_hackathon/agent_operations.py',
        'runtime/mission/intent.py', 'runtime/mission/tools.py', 'runtime/mission/target_settlement.py',
        'runtime/mission/target_projection.py', 'runtime/mission/portable_target.py',
        'runtime/mission/liability.py',
        'runtime/service_guard/service.py', 'runtime/mission/project_recipe.py',
        'runtime/mission/project_worker.py', 'runtime/mission/workspace_worker.py',
        'runtime/mission/sensorbridge_template.py', 'runtime/mission/sensorbridge_checks.py',
        'runtime/mission/sandbox_linux.py', 'runtime/mission/sandbox_worker.py',
        'runtime/mission/sandbox_contracts.py', 'runtime/mission/native/worker_gate.c',
        'runtime/mission/native/bootstrap.c', 'runtime/mission/git_publish.py',
        'runtime/mission/git_publish_worker.py', 'runtime/mission/git_objects.py', 'runtime/mission/git_recipe.py',
        'runtime/mission/git_worker.py', 'runtime/mission/install_plan.py')
SOURCE_FILES += ('runtime/mcp_bridge/adapter.py','runtime/mcp_bridge/policy.py',
        'runtime/mcp_bridge/read_ops.py','runtime/mcp_bridge/contracts.py','runtime/mcp_bridge/task_bus.py',
        'runtime/mobile_gateway/views_v2.py','protocol/mobile_mission_v2.json',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/AgentMissionView.kt')
SOURCE_FILES += ('runtime/meta_hackathon/web_agent.py','web/agent_mission.js',
        'clients/android/ANDROID_BUILD_INPUT_MANIFEST.json')
SOURCE_FILES += ('web/mobile_devices.js','web/mobile_devices_dom.js','web/qr.js')
SOURCE_FILES += ('runtime/mcp_bridge/github_remote.py','runtime/meta_hackathon/github_write.py')
SOURCE_FILES += tuple('clients/android/app/src/main/java/eu/sparkhat/aioa/companion/'+name
        for name in ('PairingProtocol.kt','TrustedHostStore.kt','CosmicScreen.kt',
                     'PairingProblem.kt','SessionRecovery.kt','RecoveryNetworkMonitor.kt'))
SOURCE_FILES += tuple('clients/android/app/src/main/res/'+name+'/strings.xml'
        for name in ('values','values-pl'))
SOURCE_FILES += ('web/cosmic_tokens.css',
        'web/cosmic_space_grotesk.ttf','web/cosmic_manrope.ttf','web/cosmic_ibm_plex_mono.ttf',
        'web/cosmic_fonts_ofl.txt',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/CosmicTheme.kt',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/PairingDelivery.kt',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/CosmicMissionPages.kt',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/CosmicComponents.kt',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/CosmicPresentation.kt',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/MissionUi.kt',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/TaskReadback.kt',
        'clients/android/app/src/main/res/values/cosmic_colors.xml',
        'clients/android/app/src/main/res/font/cosmic_space_grotesk.ttf',
        'clients/android/app/src/main/res/font/cosmic_manrope.ttf',
        'clients/android/app/src/main/res/font/cosmic_ibm_plex_mono.ttf',
        'clients/android/app/src/main/assets/licenses/cosmic_fonts_ofl.txt')
SOURCE_FILES += ('runtime/meta_hackathon/chat.py','runtime/meta_hackathon/chat_session.py','runtime/mobile_gateway/chat_views.py',
        'runtime/mobile_gateway/operator_chat.py','runtime/mobile_gateway/chrome_console.py',
        'protocol/mobile_chat_v1.json','web/mobile_chat.js',
        'clients/android/app/src/main/java/eu/sparkhat/aioa/companion/ChatView.kt')
SOURCE_FILES += ('runtime/mcp_bridge/native_read.py','runtime/mcp_bridge/official_read.py',
                 'runtime/meta_hackathon/native_tools.py')
SOURCE_FILES += ('runtime/secret_redaction.py','runtime/failure_boundary.py')
SOURCE_FILES += ('runtime/mission/python_test_contracts.py', 'runtime/mission/dependency_lock.py', 'runtime/mission/function_isolation.py', 'runtime/mission/python_function_worker.py', 'runtime/mission/python_function_child.py', 'runtime/mission/repository_worker.py', 'runtime/mission/render_recipe.py', 'runtime/mission/render_worker.py', 'runtime/mission/render_runtime.py', 'runtime/mission/render_observation.py', 'runtime/mission/repair_validation.py', 'runtime/mission/worker.py', 'runtime/mission/codex_worker.py', 'runtime/mission/patchset.py', 'runtime/mission/repair.py', 'runtime/mission/patch_capsule.py', 'runtime/mission/coding_tasks.py')
SOURCE_FILES += ('runtime/mobile_gateway/desktop.py','runtime/critical_loop/preset.py','web/white-hole.svg')
SOURCE_FILES += ('runtime/meta_hackathon/advisory.py','runtime/tools/command_grammar.py',
        'runtime/knowledge/grammar/command_patterns.json','runtime/communication/contracts.py',
        'runtime/communication/canonical_mime.py','runtime/communication/__init__.py')
SOURCE_FILES += tuple('runtime/critical_loop/cpt/'+name for name in
        ('__init__.py','sanitizer.py','schema.py','templates.py','transformer.py','preview.py'))
SOURCE_FILES += ('runtime/critical_loop/redaction.py','runtime/critical_loop/__init__.py')
SOURCE_FILES += ('runtime/mission/coding_cpl.py', 'runtime/critical_loop/service.py',
                 'runtime/critical_loop/review.py', 'runtime/critical_loop/evidence.py',
                 'runtime/critical_loop/policy.py', 'runtime/critical_loop/comparison.py')


# Runtime construction is part of the same host authority source fence.
SOURCE_FILES += ('runtime/main.py',)

# Immutable job/config joins are part of the same existing broker authority.
SOURCE_FILES += ('runtime/mission/sandbox_bindings.py',)
SOURCE_FILES += ('runtime/browser_agent/agent_preview_worker.py', 'runtime/mission/modular_chat.py',
                 'runtime/mission/modular_read.py', 'runtime/mission/modular_commander.py', 'runtime/mission/modular_web_agent.py',
                 'runtime/mission/modular_hsce.py', 'runtime/mission/modular_agent_policy.py',
                 'runtime/mission/modular_agent_usage.py', 'runtime/mission/infrastructure_snapshot.py', 'runtime/providers/model_capabilities.py',
                 'runtime/mission/modular_swarm.py', 'runtime/providers/modular_openrouter.py',
                 'runtime/mission/direct_chat.py',
                 'runtime/mission/modular_github.py', 'runtime/mission/modular_local_git.py',
                 'runtime/mission/github_qualification.py', 'runtime/mission/github_model_tools.py')
SOURCE_FILES += ('runtime/browser_agent/public_navigation.py', 'runtime/tools/public_web.py',
                 'runtime/mission/owner_public_read.py',
                 'runtime/mission/owner_public_search.py', 'runtime/mission/owner_search_live.py',
                 'runtime/mission/owner_search_scope.py', 'runtime/mission/owner_private_search.py',
                 'runtime/mission/owner_session_ledger.py', 'runtime/mission/owner_session_search.py',
                 'runtime/mission/owner_session_risk.py', 'runtime/mission/owner_session_tools.py',
                 'runtime/mission/OPR-PRIVATE-001-v2.md',
                 'runtime/providers/openrouter_catalog.py',
                 'runtime/mission/modular_connect.py', 'runtime/mission/question.py',
                 'runtime/mission/modular_capabilities.py', 'runtime/mission/modular_intent.py',
                 'runtime/mission/intent_planner.py',
                 'runtime/mission/modular_documents.py')
SOURCE_FILES += ('runtime/memory_patch/persistence/_guardian_store.py',
                 'runtime/memory_patch/persistence/_guardian_writes.py',
                 'runtime/memory_patch/persistence/_guardian_native.py', 'runtime/mission/_guardian_sandbox.py')
SOURCE_FILES += ('runtime/meta_hackathon/native_authority.py', 'runtime/mission/execution_capacity.py')
SOURCE_FILES += ('runtime/meta_hackathon/native_lineage.py', 'runtime/mobile_gateway/protected_transport.py',
                 'runtime/red_hat/native_stop_gate.py', 'runtime/mobile_gateway/owner_delegation.py',
                 'runtime/mobile_gateway/synthetic_attestation.py')


# Fixed reviewed physical Portable/Core closure; string pins never import the extra.
SOURCE_FILES += (
    'lab/archaioa/__init__.py',
    'lab/archaioa/attenuation.py',
    'lab/archaioa/canonical.py',
    'lab/archaioa/contracts.py',
    'lab/archaioa/decision_binding.py',
    'lab/archaioa/evidence.py',
    'lab/archaioa/faults.py',
    'lab/archaioa/liability.py',
    'lab/archaioa/outcome.py',
    'lab/archaioa/taint.py',
    'lab/archaioa/task_semantics.py',
    'runtime/__init__.py',
    'runtime/evidence_admission.py',
    'runtime/memory_patch/__init__.py',
    'runtime/memory_patch/adapters/cockroach/repositories.py',
    'runtime/memory_patch/contract.py',
    'runtime/memory_patch/contracts/identities.py',
    'runtime/memory_patch/contracts/scope.py',
    'runtime/memory_patch/errors.py',
    'runtime/memory_patch/persistence/retry.py',
    'runtime/memory_patch/retrieval/embeddings.py',
    'runtime/memory_patch/source_lineage.py',
    'runtime/mission/__init__.py',
    'runtime/mission/completion.py',
    'runtime/mission/contracts.py',
    'runtime/mission/job_contracts.py',
    'runtime/mission/jobs.py',
    'runtime/mission/lite_contracts.py',
    'runtime/nonzero_cloudops/__init__.py',
    'runtime/nonzero_cloudops/adapters/__init__.py',
    'runtime/nonzero_cloudops/adapters/portable.py',
    'runtime/nonzero_cloudops/adapters/resources.py',
    'runtime/nonzero_cloudops/contract.py',
    'runtime/nonzero_cloudops/models/__init__.py',
    'runtime/nonzero_cloudops/models/authority.py',
    'runtime/nonzero_cloudops/models/contracts.py',
    'runtime/nonzero_cloudops/models/digest.py',
    'runtime/nonzero_cloudops/models/enums.py',
    'runtime/nonzero_cloudops/models/errors.py',
    'runtime/nonzero_cloudops/models/identifiers.py',
    'runtime/nonzero_cloudops/models/public_enums.py',
    'runtime/nonzero_cloudops/models/redaction.py',
    'runtime/nonzero_cloudops/models/transitions.py',
    'runtime/nonzero_cloudops/models/uuid7.py',
    'runtime/nonzero_cloudops/models/validation.py',
    'runtime/nonzero_cloudops/provenance.py',
    'runtime/nonzero_cloudops/service.py',
    'runtime/nonzero_cloudops/state/__init__.py',
    'runtime/nonzero_cloudops/state/files.py',
    'runtime/providers/__init__.py',
    'runtime/providers/aureon_provider.py',
    'runtime/providers/base.py',
    'runtime/providers/gemini_provider.py',
    'runtime/providers/live_gate.py',
    'runtime/providers/messages.py',
    'runtime/providers/nebius.py',
    'runtime/providers/nvidia.py',
    'runtime/providers/openai_compatible.py',
    'runtime/providers/safety.py',
    'runtime/runtime_paths.py',
    'runtime/service_guard/__init__.py',
    'runtime/service_guard/contracts.py',
    'runtime/service_guard/https_transport.py',
    'runtime/service_guard/target.py',
    'runtime/tools/__init__.py',
    'runtime/tools/provenance.py',
)

# Exact inert coding-profile codec; no host graph or transport activation.
SOURCE_FILES += ('runtime/providers/coding_contracts.py','runtime/meta_hackathon/model_qualification.py',
                 'runtime/mission/qualified_worker.py', 'runtime/mission/coding_advice.py',
                 'runtime/meta_hackathon/selected_coding.py', 'runtime/tools/memory_hats.py')

# RECOVERY-12 Chromium: vendored owner-login browser session (MUSE
# CONSULTATION 01) plus the Core adapter and the system egress layer.
# The files live under runtime/, so the bwrap capsule mounts them
# read-only with the rest of runtime/; listing them here seals them
# into current_source() like every other reviewed source file.
SOURCE_FILES += ('runtime/browser_agent/sparkhat_browser/__init__.py',
                 'runtime/browser_agent/sparkhat_browser/allowlist.py',
                 'runtime/browser_agent/sparkhat_browser/profile.py',
                 'runtime/browser_agent/sparkhat_browser/browser.py', 'runtime/browser_agent/sparkhat_browser/document.py',
                 'runtime/browser_agent/sparkhat_browser/handover.py',
                 'runtime/browser_agent/sparkhat_browser/cli.py',
                 'runtime/browser_agent/sparkhat_browser/__main__.py',
                 'runtime/browser_agent/sparkhat_browser/egress.py',
                 'runtime/browser_agent/sparkhat_browser/p1_broker.py',
                 'runtime/browser_agent/sparkhat_browser/p1_launch.py',
                 'runtime/browser_agent/sparkhat_browser/p1_bridge.py',
                 'runtime/browser_agent/sparkhat_browser/p2_route.py',
                 'runtime/browser_agent/sparkhat_browser/c5_tabs.py',
                 'runtime/browser_agent/sparkhat_browser/c5_review.py',
                 'runtime/browser_agent/sparkhat_browser/c5_e2e.py',
                 'runtime/browser_agent/sparkhat_browser/c5_session.py',
                 'runtime/browser_agent/sparkhat_browser/c5_return.py',
                 'runtime/browser_agent/sparkhat_browser/document_tabs.py',
                 'runtime/browser_agent/sparkhat_browser/document_pair.py',
                 'runtime/browser_agent/sparkhat_browser/native_quarantine.py',
                 'runtime/browser_agent/sparkhat_browser/e2_control.py',
                 'runtime/browser_agent/sparkhat_browser/owner_interval.py',
                 'runtime/browser_agent/sparkhat_browser/e4_capture.py',
                 'runtime/browser_agent/sparkhat_browser/manual_return.py',
                 'runtime/mission/spark_p1_qualification.py', 'runtime/mission/spark_journey.py',
                 'runtime/mission/spark_tool_contract.py',
                 'runtime/browser_agent/sparkhat_browser/p1_worker.py',
                 'runtime/browser_agent/sparkhat_browser/core.py',
                 'runtime/browser_agent/sparkhat_browser/_private_fs.py',
                 'runtime/browser_agent/sparkhat_browser/download_sink.py',
                 'runtime/browser_agent/sparkhat_browser/download_stream.py',
                 'runtime/browser_agent/sparkhat_browser/owner_tools.py',
                 'runtime/browser_agent/sparkhat_browser/session_urls.py')

def sealed_source_path(relative, *, root=None):
    """Check the root and every component on each use, including the final file."""
    base = ROOT if root is None else Path(root).absolute()
    name = os.fspath(relative)
    parts = name.split(os.sep)
    if name.startswith(os.sep) or '..' in parts:
        raise ValueError('META_SOURCE_PATH_DENIED')
    path = os.fspath(base)
    mode = os.lstat(path).st_mode
    if stat.S_ISLNK(mode):
        raise ValueError('META_SOURCE_PATH_DENIED')
    for piece in parts:
        if piece in ('', '.'):
            continue
        path = os.path.join(path, piece)
        mode = os.lstat(path).st_mode
        if stat.S_ISLNK(mode):
            raise ValueError('META_SOURCE_SYMLINK_DENIED')
    if not stat.S_ISREG(mode):
        raise ValueError('META_SOURCE_TYPE_DENIED')
    return Path(path)


def current_source(*, openrouter_coding=False, expected_files=None):
    files = SOURCE_FILES
    if openrouter_coding:
        files += ('runtime/mcp_bridge/github_app_read.py', 'runtime/mission/rapid_coding.py',
                  'runtime/mission/modular_coding.py', 'runtime/mission/modular_coding_effects.py',
                  'runtime/mission/openrouter_handoff.py',
                  'runtime/mission/openrouter_cpl.py', 'runtime/mission/modular_chat.py',
                  'runtime/mission/modular_pdf.py', 'runtime/mission/spark_report_publication.py',
                  'runtime/mission/selected_publication.py', 'runtime/webapp.py')
    digests = {p: hashlib.sha256(sealed_source_path(p).read_bytes()).hexdigest() for p in files}
    if expected_files is not None and any(digests.get(path) != digest for path, digest in expected_files.items()):
        raise ValueError('META_SOURCE_SEAL_DENIED')
    capsule = canonical_sha256(digests)
    if ROOT == Path('/opt/aioa-direct-chat/image'):
        # A protected image has neither .git nor an owner-controlled Git executable.
        # Only the assessor-bound release can supply its HEAD.
        try:
            import release_target
            if Path(release_target.__file__) != ROOT / 'release_target.py':
                raise ValueError('META_SOURCE_SEAL_DENIED')
            return release_target.protected_source(digests), capsule
        except (ImportError, OSError, AttributeError, KeyError, TypeError, RuntimeError, ValueError):
            raise ValueError('META_SOURCE_SEAL_DENIED') from None
    sha = subprocess.run(['git', '--no-optional-locks', '-C', str(ROOT), 'rev-parse', 'HEAD'],
                         capture_output=True, text=True, timeout=3, check=False).stdout.strip()
    return sha if len(sha) == 40 else capsule[:40], capsule


class OfflineMetaComposition:
    def __init__(self, root, *, delay_seconds=.6, source_probe=current_source):
        from main import create_runtime

        from runtime.personal_ai_fixture import DurableFactory
        self.root = Path(root).absolute()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.root.lstat()
        if (not stat.S_ISDIR(info.st_mode) or self.root.is_symlink() or info.st_uid != os.getuid()
                or info.st_mode & 0o077): raise ValueError('META_PRIVATE_STATE_DENIED')
        self._lease = os.open(self.root/'runtime.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try: fcntl.flock(self._lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self._lease); raise ValueError('META_RUNTIME_ALREADY_ACTIVE') from None
        self._closed = False
        clock = lambda: datetime.now(UTC)
        scope = OwnerScope('offline-fixture', 'offline-operator', 'offline-meta', 'single-runtime')
        self.core = CoreAdmission(LocalOwnerAssignment(scope,
            frozenset({Capability.READ, Capability.COMMIT, Capability.OWNER_APPROVAL, Capability.MANAGE}),
            frozenset({'offline-fixture'}), frozenset({MODEL}), operator_approved=True), clock=clock)
        self.runtime = create_runtime(inspection_only=True)
        self.runtime._memory_patch_admission = self.core
        self.manager = ProviderManager(ROOT, meta_only=True)
        def fixture(payload, cancel, timeout):
            value = json.loads(payload['messages'][-1]['content']); value.pop('instruction')
            body = {'id': 'chatcmpl-offline-fixture', 'model': MODEL, 'choices': [{'index': 0,
                'finish_reason': 'tool_calls', 'message': {'role': 'assistant', 'content': None,
                'tool_calls': [{'id': 'call_'+value['task_id'], 'type': 'function', 'function': {
                    'name': 'navigate_read', 'arguments': json.dumps(value, sort_keys=True)}}]}}],
                'usage': {'prompt_tokens': 50, 'completion_tokens': 30, 'total_tokens': 80}}
            return 200, json.dumps(body).encode()
        self.manager.configure_meta(MetaModelProvider(mode='MOCK', transport=fixture))
        self.runtime.provider_manager = self.manager
        state = self.root/'core-records.json'
        if state.exists() and (state.is_symlink() or not stat.S_ISREG(state.stat().st_mode)
                               or state.stat().st_mode & 0o077): raise ValueError('META_PRIVATE_STATE_DENIED')
        self.runner = TransactionRunner(self.core, DurableFactory(state))
        self.ledger = CoreWarrantLedger(self.core, self.runner, scope, clock=clock)
        self.driver = FixtureReadDriver(delay_seconds=delay_seconds)
        self.browser = ChromeReadAdapter(self.driver)
        self.missions = MissionService(self.ledger, self.manager, self.browser, source_probe)

    def enable_unified(self, *, config=None):
        """Explicit labelled fixture composition of the existing app, not LIVE GO."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        from runtime.mission.project_recipe import prepare_sensorbridge_sandbox
        from runtime.mission.sandbox_linux import load_host_config, save_host_config
        from runtime.mobile_gateway.service import MobileGateway
        from runtime.mobile_gateway.wire import Identity
        if hasattr(self,'mobile'):raise ValueError('UNIFIED_ALREADY_CONFIGURED')
        if config is None:
            cache=self.root/('sandbox-'+self.missions.source_probe()[1][:16])
            if (cache/'host-config.json').exists():config=load_host_config(cache,trusted_root=self.root)
            else:
                config=prepare_sensorbridge_sandbox(cache,workspace='workspace-sensorbridge')
                save_host_config(config)
        self.missions.bind_agent_tools(config,self.core.local_operator(Capability.OWNER_APPROVAL))
        # Only this profile's freshly generated fixture key, never user/API keys.
        key_path=self.root/'fixture-transport-key.pem'
        if key_path.exists():
            info=key_path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.getuid() or info.st_mode&0o077 or info.st_size>1024:
                raise ValueError('UNIFIED_FIXTURE_KEY_DENIED')
            fd=os.open(key_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            try:key=serialization.load_pem_private_key(os.read(fd,1025),password=None)
            finally:os.close(fd)
        else:
            key=ec.generate_private_key(ec.SECP256R1())
            raw=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
            fd=os.open(key_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            try:
                with os.fdopen(fd,'wb',closefd=False) as stream:stream.write(raw);stream.flush();os.fsync(fd)
            finally:os.close(fd)
        self.mobile=MobileGateway(self.missions,identity=Identity(key),fixture=True)
        return self

    def close(self):
        if self._closed: return
        self._closed = True
        try:
            self.missions.close(); self.runner.close(); self.runtime.close()
        finally:
            os.close(self._lease)


def _desktop_operator_uid():
    """Authenticate the actual OS subject through the existing system polkit.

    No flag, model text, environment identity or persisted JSON grants admission.
    PID/start-time/UID are bound together to prevent PID-reuse substitution.
    """
    try:
        uid,pid=os.getuid(),os.getpid()
        if uid==0:raise AdmissionError()
        for name in ('/usr/bin/pkcheck','/usr/bin/loginctl'):
            info=Path(name).lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:raise AdmissionError()
        environment={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'}
        for name in ('DISPLAY','XAUTHORITY'):
            if name in os.environ:environment[name]=os.environ[name]
        session=subprocess.run(['/usr/bin/loginctl','show-session','self','-p','User','-p','Active','-p','Remote'],
            env=environment,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=10,check=False)
        fields=dict(line.split('=',1) for line in session.stdout.splitlines() if '=' in line)
        if session.returncode or fields!={'User':str(uid),'Remote':'no','Active':'yes'}:raise AdmissionError()
        raw=Path('/proc/self/stat').read_text();started=raw[raw.rfind(')')+2:].split()[19]
        result=subprocess.run(['/usr/bin/pkcheck','--action-id','org.freedesktop.policykit.exec',
            '--process',f'{pid},{started},{uid}','--allow-user-interaction'],env=environment,
            stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=120,check=False)
        if result.returncode!=0:raise AdmissionError()
        return uid,{'method':'SYSTEM_POLKIT_ACTIVE_LOCAL_SESSION','action':'org.freedesktop.policykit.exec',
            'uid':uid,'pid':pid,'process_start':started}
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        raise AdmissionError() from error


class NativeMobileComposition:
    """Read-only phone transport in the existing app, without a model/worker.

    One admitted Core, MissionService and native TransactionRunner. The local
    persistent record adapter carries all mobile records and native audit/outbox.
    This is neither OfflineMetaComposition nor a promotion of its fixture data.
    """
    def __init__(self,root,*,origin,source_probe=current_source,chat=False,key_path=None,existing_profile=False,
                 host_composition: "NativeHostCompositionConfig | None" = None, offline_candidates=None,
                 coding_cpl_service=None, openrouter_coding=False, managed_python=None,
                 offline_read_transport=False):
        import time

        from runtime.mobile_gateway import wire
        if type(openrouter_coding) is not bool:
            raise AdmissionError()
        self.openrouter_coding = openrouter_coding
        self.openrouter_handoff = None
        if host_composition is not None:
            from .native_authority import NativeHostCompositionConfig

            if type(host_composition) is not NativeHostCompositionConfig or chat is not False:
                raise AdmissionError()
        from runtime.mission.rapid_coding import ManagedPythonEnrollment
        combined = host_composition is not None and host_composition.openrouter_coding
        if (combined != (type(managed_python) is ManagedPythonEnrollment)
                or host_composition is not None and openrouter_coding != combined
                or managed_python is not None and not combined
                or combined and (existing_profile or offline_candidates is not None or coding_cpl_service is not None
                                 or source_probe is not current_source)):
            raise AdmissionError()
        if combined:
            managed_python.check_spec(host_composition)
        if type(offline_read_transport) is not bool or offline_read_transport and not combined:
            raise AdmissionError()
        self._offline_read_transport = offline_read_transport
        self._transport_gate = None
        self.managed_python = managed_python
        if coding_cpl_service is not None:
            from critical_loop.service import CriticalPromptLoopService

            if (host_composition is None or not host_composition.selected_coding
                    or type(coding_cpl_service) is not CriticalPromptLoopService):
                raise AdmissionError()
        if offline_candidates is not None:
            from runtime.mission.worker import CandidatePatch
            if (host_composition is None or host_composition.coding_backend_registry is not None
                    or type(offline_candidates) is not tuple or not 1 <= len(offline_candidates) <= 3
                    or any(type(candidate) is not CandidatePatch for candidate in offline_candidates)):
                raise AdmissionError()
        if offline_candidates is not None:
            from runtime.mission.worker import CandidateFile
            offline_candidates = tuple(CandidatePatch(tuple(CandidateFile(file.path, file.text)
                for file in candidate.files)) for candidate in offline_candidates)
        self._offline_candidates = offline_candidates
        self._host_composition=host_composition
        self.foundation=None
        self.origin=wire.origin(origin)
        if self.origin=='https://fixture.invalid':raise AdmissionError()
        from runtime.mobile_gateway.desktop import (
            signing_key_identity,
            validate_existing_profile,
        )
        if type(existing_profile) is not bool:raise AdmissionError()
        self._existing_profile=validate_existing_profile(root) if existing_profile else None
        if host_composition is not None and host_composition.selected_coding and self._existing_profile is None:
            raise AdmissionError()
        self._existing_host_key=signing_key_identity(root) if existing_profile else None
        self.uid,self.operator_authentication=_desktop_operator_uid()
        if self._existing_profile is not None and (validate_existing_profile(root)!=self._existing_profile
                or signing_key_identity(root)!=self._existing_host_key):
            raise AdmissionError()
        if type(chat) is not bool:raise AdmissionError()
        from runtime.providers.meta_model_api import KEY_FILE, key_metadata
        self.chat_enabled=chat
        self._meta_key_path=Path(key_path) if key_path is not None else KEY_FILE
        if chat and not key_metadata(self._meta_key_path)['configured']:raise ValueError('META_KEY_NOT_CONFIGURED')
        self.profile='NATIVE_ADVISORY_CHAT_V1' if chat else 'NATIVE_STATUS_READ_ONLY_V1'
        if self.openrouter_coding and source_probe is current_source:
            from functools import partial

            source_probe = partial(current_source, openrouter_coding=True)
        self.source_probe,self.source=source_probe,tuple(source_probe())
        self._auth_deadline=time.monotonic()+3600
        import threading
        self._operator_renew_lock=threading.Lock()
        self._operator_renew_attempts=set()
        self._credit_observation=None
        self._credit_policy_binding=None
        self.root=Path(root).absolute()
        self.root.mkdir(mode=0o700,parents=True,exist_ok=True)
        info=self.root.lstat()
        if (not stat.S_ISDIR(info.st_mode) or self.root.resolve()!=self.root or info.st_uid!=self.uid
                or info.st_mode&0o077):raise AdmissionError()
        self._lease=os.open(self.root/'runtime.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        info=os.fstat(self._lease)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=self.uid or info.st_nlink!=1 or info.st_mode&0o077:
            os.close(self._lease);raise AdmissionError()
        try:fcntl.flock(self._lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:os.close(self._lease);raise AdmissionError() from None
        self._closed=False
        self._native_close_lock=threading.Lock()
        self._native_close_owner=None
        self._native_close_steps={}
        self._coding_cpl_service = coding_cpl_service
        self._native_close_uncertain=False
        self._native_initialization_stage='LEASE_ONLY'
        try:
            if self._existing_profile is not None and (validate_existing_profile(root)!=self._existing_profile
                    or signing_key_identity(root)!=self._existing_host_key):raise AdmissionError()
            self._initialize()
        except BaseException as error:
            if self._host_composition is None:
                self.close()
            else:
                try:self.close()
                except BaseException as cleanup_error:
                    raise error from cleanup_error
            raise

    def _initialize(self):
        if self._existing_profile is not None:
            from runtime.mobile_gateway.desktop import signing_key_identity
            if signing_key_identity(self.root)!=self._existing_host_key:raise AdmissionError()
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from main import create_runtime

        from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory
        from runtime.mobile_gateway import wire
        from runtime.mobile_gateway.service import MobileGateway
        scope=OwnerScope('local-linux',f'uid-{self.uid}','aioa-main','mobile-status')
        # True is derived from successful system authentication above, never a
        # caller-supplied approval flag or a synthetic fixture assignment.
        admitted=self.operator_authentication['uid']==os.getuid()
        capabilities={Capability.READ,Capability.COMMIT,Capability.OWNER_APPROVAL}
        if self.chat_enabled or self._host_composition is not None or self.openrouter_coding:
            capabilities.add(Capability.MANAGE)
        hats={'mobile-status'};models={MODEL if self.chat_enabled else 'NO_MODEL_PAIRING'}
        if self.openrouter_coding:
            from runtime.mission.job_contracts import MODEL as JOURNAL_ADVISORY_MODEL

            capabilities.update({Capability.PROPOSE, Capability.VALIDATE})
            hats.add('research')
            models.update({JOURNAL_ADVISORY_MODEL, MODEL})
            if self.managed_python is not None:
                models.add(self.managed_python.model)
        if self._host_composition is not None:
            hats.add(self._host_composition.project_source.workspace_id)
            models.add('aioa/offline-host-worker-v1')
            if self._host_composition.to_dict()['profile'] == 'OWNED_WORKER_MODEL_B_V1':
                from runtime.mission.qualified_worker import MODEL as qualification_model
                models.add(qualification_model)
            if self._host_composition.coding_backend_registry is not None:
                models.discard('NO_MODEL_PAIRING')
                models.update(self._host_composition.coding_model_ids())
            if self._coding_cpl_service is not None and self._coding_cpl_service.scope == 'TEST':
                from runtime.mission.coding_cpl import FIXTURE_MODEL

                models.add(FIXTURE_MODEL)
        self._native_initialization_stage='CORE_ACQUISITION_STARTED'
        deployment = None
        if self.managed_python is not None:
            from runtime.core_admission import DeploymentStoreBinding, DeploymentStoreMode

            directory = self.root / 'guardian'
            directory.mkdir(mode=0o700, exist_ok=True)
            info = directory.lstat()
            deployment = DeploymentStoreBinding(scope, 'native-mobile-chat-v1',
                self._host_composition.digest[:32], str(directory), (info.st_dev, info.st_ino),
                DeploymentStoreMode.NEW_ONLY)
        self.core=CoreAdmission(LocalOwnerAssignment(scope,frozenset(capabilities),
            frozenset(hats),frozenset(models),operator_approved=admitted, deployment_store=deployment))
        self.instance_id=self.core.local_operator(Capability.READ).actor_session_id
        if self._host_composition is None:
            self.runtime=create_runtime(inspection_only=True,borrowed_admission=self.core)
        factory = (LocalCoreRecordFactory.for_deployment(self.core, self.core.local_operator(Capability.MANAGE))
                   if deployment is not None else LocalCoreRecordFactory(self.root/'core-records.sqlite3',self.core,
                       expected_file=self._existing_profile))
        self.runner = TransactionRunner(self.core, factory)
        self.ledger=CoreWarrantLedger(self.core,self.runner,scope)
        self.manager=None
        if self.chat_enabled:
            self.manager=ProviderManager(ROOT,meta_only=True)
            self.manager.configure_meta(MetaModelProvider(mode='LIVE',key_path=self._meta_key_path))
        self.missions=MissionService(self.ledger,self.manager,None,self.source_probe)
        path=self.root/'host-signing-key.pem'
        if path.exists() or path.is_symlink():
            info=path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid!=self.uid or info.st_nlink!=1
                    or info.st_mode&0o077 or info.st_size>1024):raise AdmissionError()
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                opened=os.fstat(fd)
                if self._existing_host_key is not None and (opened.st_dev,opened.st_ino,opened.st_size,opened.st_mtime_ns)!=self._existing_host_key:
                    raise AdmissionError()
                key=serialization.load_pem_private_key(os.read(fd,1025),password=None)
            finally:os.close(fd)
        else:
            if self._existing_profile is not None:raise AdmissionError()
            key=ec.generate_private_key(ec.SECP256R1())
            data=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
        self.identity=wire.Identity(key)
        self.tls_verified=False
        self.mobile=MobileGateway(self.missions,identity=self.identity,native_host=self)
        if self.chat_enabled or self.openrouter_coding:
            from runtime.mission.governor import (
                CoreDualGovernor,
                GovernorPolicy,
                Limits,
            )
            limits=Limits(50000000,20)
            self.chat_governor=CoreDualGovernor(self.core,self.runner,GovernorPolicy(scope,'native-mobile-chat-v1',limits,limits,limits,max_clock_step_seconds=120 if self.managed_python is not None else 3600))
            if self._host_composition is None:
                self.chat_governor.start_epoch(self.core.local_operator(Capability.MANAGE))
            from .native_tools import chat_read_context
            self.missions.bind_chat(self.chat_governor,self._chat_authority,
                read_context_probe=lambda request_id:chat_read_context(self,request_id),
                credit_balance_probe=self._chat_credit_authority)
            if self.openrouter_coding and self._host_composition is None:
                from runtime.mission.intent import CoreIntentJournal

                self.intent_journal = CoreIntentJournal(self.ledger, self.chat_governor)
        if deployment is None:
            self._record_initial_admission()
        if self._host_composition is not None:
            from .native_authority import NativeAuthorityFoundation
            foundation = NativeAuthorityFoundation.bind_owner(self,self._host_composition)
            if (self._offline_candidates is not None or self._host_composition.selected_coding
                    or self._host_composition.openrouter_coding):
                from .native_coding import bind_native_coding
                bind_native_coding(self, self._offline_candidates, cpl_service=self._coding_cpl_service)
            if deployment is not None:
                self._record_initial_admission()
            self.runtime=create_runtime(inspection_only=True, coding_tasks=getattr(self, 'coding_tasks', None),
                                        borrowed_admission=self.core)
            foundation.finish_owner(self.runtime)
            if deployment is None and (self._offline_candidates is not None or self._host_composition.selected_coding):
                self.runner._factory.bind_native_history(foundation.access)
        if self._offline_read_transport:
            from runtime.red_hat.native_stop_gate import NativeStopCasGate, bind_transaction_runner

            self._transport_gate = NativeStopCasGate(str(self.root))
            bind_transaction_runner(self.runner, self._transport_gate)

    @native_producer
    def _record_initial_admission(self):
        now = int(datetime.now(UTC).timestamp())

        def record(tx):
            self.mobile._record(tx, 'mobile-operator-' + self.instance_id,
                {'state': 'MOBILE_OPERATOR_ADMISSION', 'authentication': self.operator_authentication,
                 'source_sha': self.source[0], 'capsule_digest': self.source[1],
                 'core_instance_id': self.instance_id}, at=now)

        self.mobile._run(Capability.COMMIT, record)

    def readiness(self, reader_capture):
        from .native_coding import startup_observation
        return startup_observation(self, reader_capture)

    def operator_principal(self):
        import time
        if self.foundation is None:
            if (self._closed or os.getuid()!=self.uid or time.monotonic()>=self._auth_deadline
                    or tuple(self.source_probe())!=self.source):raise AdmissionError()
            return self.core.local_operator(Capability.OWNER_APPROVAL)
        try:
            current=tuple(self.source_probe())
            if (self._closed or os.getuid()!=self.uid or time.monotonic()>=self._auth_deadline
                    or current!=self.source):raise AdmissionError()
        except (ValueError,OSError):
            if self.foundation is not None:self.foundation.lifecycle.invalidate_admission()
            raise
        return self.core.local_operator(Capability.OWNER_APPROVAL)

    def _chat_authority(self,task):
        """Recheck the admitted OS owner and actual registered device/session."""
        import time

        from runtime.memory_patch.persistence.ports import RecordKind
        try:
            with failure_boundary('NATIVE_CHAT_AUTHORITY_DENIED'):
                self.operator_principal()
                if task.source_sha!=self.source[0]:return False
                if task.actor=='LINUX_OWNER':
                    return task.session_id==canonical_sha256(self.instance_id)[:32]
                device=self.mobile._get('mobile-device-'+task.device_id)
                if device is None or device.payload.get('revoked') is not False:return False
                rows=self.mobile._run(Capability.READ,lambda tx:tx.scan(RecordKind.OPERATION,limit=128,states=('MOBILE_SESSION',)))
                return any(r.payload.get('session_id')==task.session_id and r.payload.get('device_id')==task.device_id
                    and r.payload.get('core_instance_id')==self.instance_id and r.payload.get('revoked') is False
                    and r.payload['expires_at']>time.time() and r.payload.get('source_sha')==self.source[0]
                    and r.payload.get('capsule_digest')==self.source[1] for r in rows)
        except (ValueError, RepairBoundaryError):return False

    def _chat_credit_authority(self,request):
        """Pure projection of a committed native OWNER dashboard attestation.

        This is explicitly human-observed credit, not an invented billing API.
        No model/file/env assertion can populate this projection. It expires,
        binds the exact configured key metadata, source and current instance.
        """
        import time
        try:
            with failure_boundary('NATIVE_CREDIT_AUTHORITY_DENIED'):
                self._require_qualified_operator();value=self._credit_observation
                if value is None:return False
                info=self._meta_key_path.lstat()
                key=canonical_sha256((info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns))
                if not (value['issued_at']<=time.time()<value['expires_at']
                        and value['core_instance_id']==self.instance_id
                        and (value['source_sha'],value['capsule_digest'])==self.source
                        and value['key_metadata_digest']==key
                        and (value['policy_epoch'],value['policy_request_id'])==self._credit_policy_binding):return False
                return request is None or request.estimate()*10**9<=value['credit_nano']
        except (ValueError, RepairBoundaryError):return False

    def qualify_tls(self,port):
        """System-CA/hostname/TLS1.3 plus a signed challenge of this same app."""
        import base64
        import http.client
        import secrets
        import socket
        import ssl
        import time
        from urllib.parse import urlsplit

        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        from runtime.mobile_gateway import wire
        self.operator_principal()
        context=ssl.create_default_context()
        context.minimum_version=context.maximum_version=ssl.TLSVersion.TLSv1_3
        peer=context.wrap_socket(socket.create_connection(('127.0.0.1',port),timeout=8),
            server_hostname=urlsplit(self.origin).hostname)
        try:
            if peer.version()!='TLSv1.3':raise AdmissionError()
            certificate=x509.load_der_x509_certificate(peer.getpeercert(binary_form=True))
            challenge=secrets.token_hex(32)
            client=http.client.HTTPConnection('127.0.0.1',port,timeout=8);client.sock=peer
            client.request('GET',wire.BASE+'/capabilities',headers={'Host':urlsplit(self.origin).netloc,'X-AIOA-Challenge':challenge})
            response=client.getresponse();raw=response.read(65537)
            if response.status!=200 or len(raw)>65536:raise AdmissionError()
            value=wire.strict_json(raw);proof=value['proof']
            wire.verify(self.identity.spki,value['signature'],proof)
            caps=value['capabilities'];now=int(time.time())
            if (proof['challenge']!=challenge or proof['origin']!=self.origin or proof['host_spki']!=self.identity.spki
                    or proof['schema']!='aioa.mobile.host-proof.v1' or proof['audience']!=self.identity.audience
                    or proof['owner_scope_digest']!=self.mobile.owner_scope_digest
                    or (proof['source_sha'],proof['capsule_digest'])!=self.source
                    or not proof['issued_at']<=now<proof['expires_at']<=proof['issued_at']+30
                    or proof['capabilities_sha256']!=wire.digest(wire.canonical(caps))
                    or caps['profile']!=self.profile or caps['chat'] is not self.chat_enabled
                    or any(caps[k] is not False for k in ('run','approve','meta_spend','native_execute','github_write','install'))):
                raise AdmissionError()
            public=certificate.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
            self.tls_pin='sha256/'+base64.b64encode(hashlib.sha256(public).digest()).decode()
            self.tls_certificate_sha256=hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest()
            self._tls_expires=certificate.not_valid_after.replace(tzinfo=UTC).timestamp()
            if self._tls_expires<=time.time()+300:raise AdmissionError()
            self.tls_verified=True
        finally:peer.close()

    def _require_qualified_operator(self):
        """Qualify actual Native source/TLS outside transactions and lifecycle locks."""
        import time
        self.operator_principal()
        if not self.tls_verified or time.time()>=self._tls_expires:raise AdmissionError()

    def public_settings(self):
        self._require_qualified_operator()
        return {'profile':self.profile,'origin':self.origin,'tls_spki_pin':self.tls_pin,
            'host_spki':self.identity.spki,'source_sha':self.source[0],'capsule_digest':self.source[1],
            'operator_authentication':self.operator_authentication,'model_calls':self.model_calls()}

    def model_calls(self):
        if not self.chat_enabled:return 0
        from runtime.memory_patch.persistence.ports import RecordKind
        from runtime.providers.meta_receipts import FILTER
        return self.mobile._run(Capability.READ,lambda tx:len(tx.scan(RecordKind.OPERATION,limit=128,states=FILTER)))

    def operator_auth_status(self):
        """Private socket metadata, including when the OS admission lease expired."""
        import time
        if self._closed or os.getuid()!=self.uid:raise AdmissionError()
        row=self.mobile._get('mobile-operator-'+self.instance_id)
        if row is None:raise AdmissionError()
        current=tuple(self.source_probe())==self.source
        ready=current and self.tls_verified and time.time()<self._tls_expires and time.monotonic()<self._auth_deadline
        if self.foundation is not None:
            from .native_authority import NativePhase
            ready=ready and self.foundation.lifecycle.phase is NativePhase.CAPACITY_ADMIN
        return {'schema':'aioa.operator-auth-status.v1','state':'READY' if ready else 'AUTH_REQUIRED',
            'source_sha':self.source[0],'capsule_digest':self.source[1],'core_instance_id':self.instance_id,
            'admission_revision':row.revision,'current_source':current,'automatic_retry':False}

    def renew_operator(self,value,invalidate_console):
        """Native local PolicyKit takeover, never accepted from HTTP/model data.

        The socket server holds its existing web lock before this method takes
        the mission lock. Epoch and admission use separate Core transactions:
        uncertainty in either leaves the RAM lease closed, without retry.
        """
        import time

        from runtime.mobile_gateway import wire
        if self.foundation is not None:return self._renew_foundation(value,invalidate_console)
        if not callable(invalidate_console):raise AdmissionError()
        if set(value)!={'op','request_id','source_sha','capsule_digest','core_instance_id','admission_revision'}:
            raise wire.MobileError(400)
        if (type(value['request_id']) is not str or not wire.HEX32.fullmatch(value['request_id'])
                or type(value['admission_revision']) is not int):raise wire.MobileError(400)
        if not self._operator_renew_lock.acquire(timeout=1):raise wire.MobileError(409)
        try:
            status=self.operator_auth_status()
            target=('source_sha','capsule_digest','core_instance_id')
            if (not status['current_source'] or any(value[k]!=status[k] for k in target)
                    or not self.tls_verified or time.time()>=self._tls_expires):raise AdmissionError()
            identity='mobile-operator-renew-'+value['request_id']
            prior=self.mobile._get(identity)
            if prior is not None:
                if prior.payload.get('request_digest')!=canonical_sha256(value):raise AdmissionError()
                return dict(status,renewal='READBACK_ONLY')
            if value['admission_revision']!=status['admission_revision']:raise AdmissionError()
            if value['request_id'] in self._operator_renew_attempts or len(self._operator_renew_attempts)>=128:
                raise wire.MobileError(409)
            if not self.missions._lock.acquire(timeout=1):raise wire.MobileError(409)
            try:
                if any(worker.is_alive() for worker in self.missions._workers.values()):raise wire.MobileError(409)
                self._operator_renew_attempts.add(value['request_id'])
                uid,authentication=_desktop_operator_uid()
                # Fence access before any durable takeover or uncertainty.
                self._auth_deadline=0
                self._credit_observation=None
                self._credit_policy_binding=None
                if (uid!=self.uid or authentication.get('uid')!=self.uid
                        or self._closed or tuple(self.source_probe())!=self.source
                        or time.time()>=self._tls_expires):raise AdmissionError()
                epoch=None
                if self.chat_enabled:
                    self.missions._chat_session=None
                    epoch=self.chat_governor.start_epoch(self.core.local_operator(Capability.MANAGE))
                now=int(time.time())
                def record(tx):
                    from runtime.memory_patch.persistence.ports import RecordKind
                    key='mobile-operator-'+self.instance_id
                    old=tx.get(RecordKind.OPERATION,key)
                    if old is None or old.revision!=value['admission_revision']:raise AdmissionError()
                    self.mobile._record(tx,key,{'state':'MOBILE_OPERATOR_ADMISSION','authentication':authentication,
                        'source_sha':self.source[0],'capsule_digest':self.source[1],
                        'core_instance_id':self.instance_id,'policy_epoch':epoch},old,at=now)
                    self.mobile._record(tx,identity,{'state':'MOBILE_OPERATOR_RENEW_AUTHENTICATED',
                        'request_digest':canonical_sha256(value),'source_sha':self.source[0],
                        'capsule_digest':self.source[1],'core_instance_id':self.instance_id,
                        'policy_epoch':epoch},at=now)
                self.mobile._run(Capability.COMMIT,record)
                # Native callback only, under the existing service lock. Old
                # cookies, delivery grants and CSRF cannot survive takeover.
                invalidate_console()
                if tuple(self.source_probe())!=self.source or time.time()>=self._tls_expires:raise AdmissionError()
                self.operator_authentication=authentication
                status=self.operator_auth_status()
                if not status['current_source'] or time.time()>=self._tls_expires:raise AdmissionError()
                self._auth_deadline=time.monotonic()+3600
                return dict(status,state='READY',renewal='AUTHENTICATED')
            finally:self.missions._lock.release()
        finally:self._operator_renew_lock.release()

    @native_producer
    def _renew_foundation(self,value,invalidate_console):
        import time

        from runtime.memory_patch.persistence.ports import TransactionContext
        from runtime.mobile_gateway import wire

        from .native_authority import NativeCapacityCoreView, NativePhase
        if not callable(invalidate_console) or set(value)!={'op','request_id','source_sha','capsule_digest','core_instance_id','admission_revision'}:
            raise AdmissionError()
        if (type(value['request_id']) is not str or not wire.HEX32.fullmatch(value['request_id'])
                or type(value['admission_revision']) is not int):raise AdmissionError()
        if not self._operator_renew_lock.acquire(timeout=1):raise AdmissionError()
        lifecycle=self.foundation.lifecycle
        renewing=False
        try:
            with lifecycle.lock:
                if self._closed or lifecycle._renewing or lifecycle.phase not in (NativePhase.CAPACITY_ADMIN,NativePhase.FENCED):raise AdmissionError()
                lifecycle._renewing+=1;renewing=True
            status=self.operator_auth_status()
            if (not status['current_source'] or any(value[k]!=status[k] for k in
                    ('source_sha','capsule_digest','core_instance_id'))):raise AdmissionError()
            lifecycle.invalidate_admission()
            self._auth_deadline=0
            with lifecycle.lock:
                if lifecycle._calls or lifecycle._capturing or self.foundation.access._originals or lifecycle._handles:
                    raise AdmissionError()
                generation=lifecycle.admission_generation
            principal=self.core.local_operator(Capability.READ)
            view=self.runner.run(TransactionContext(principal,Capability.READ),
                lambda tx:NativeCapacityCoreView.read_in_transaction(tx,self.foundation))
            view.require_idle()
            identity='mobile-operator-renew-'+value['request_id']
            prior=self.mobile._get(identity)
            if prior is not None:
                if prior.payload.get('request_digest')!=canonical_sha256(value):raise AdmissionError()
                return dict(status,renewal='READBACK_ONLY')
            if value['admission_revision']!=status['admission_revision']:raise AdmissionError()
            if value['request_id'] in self._operator_renew_attempts or len(self._operator_renew_attempts)>=128:raise AdmissionError()
            self._operator_renew_attempts.add(value['request_id'])
            uid,authentication=_desktop_operator_uid()  # No service/lifecycle lock held.
            new_deadline=time.monotonic()+3600
            with lifecycle.lock:
                if lifecycle.admission_generation!=generation or lifecycle.phase is not NativePhase.FENCED:raise AdmissionError()
            if (uid!=self.uid or authentication.get('uid')!=self.uid or self._closed
                    or tuple(self.source_probe())!=self.source or not self.tls_verified
                    or time.time()>=self._tls_expires):raise AdmissionError()
            self._credit_observation=self._credit_policy_binding=None
            state=self.foundation.governor.inspect(self.core.local_operator(Capability.READ))
            epoch=self.foundation.governor.start_epoch(self.core.local_operator(Capability.MANAGE)) if state['epoch'] else None
            now=int(time.time())
            def record(tx):
                from runtime.memory_patch.persistence.ports import RecordKind
                key='mobile-operator-'+self.instance_id
                old=tx.get(RecordKind.OPERATION,key)
                if (old is None or old.revision!=value['admission_revision']
                        or lifecycle.admission_generation!=generation or lifecycle.phase is not NativePhase.FENCED):raise AdmissionError()
                self.mobile._record(tx,key,{'state':'MOBILE_OPERATOR_ADMISSION','authentication':authentication,
                    'source_sha':self.source[0],'capsule_digest':self.source[1],
                    'core_instance_id':self.instance_id,'policy_epoch':epoch},old,at=now)
                self.mobile._record(tx,identity,{'state':'MOBILE_OPERATOR_RENEW_AUTHENTICATED',
                    'request_digest':canonical_sha256(value),'source_sha':self.source[0],'capsule_digest':self.source[1],
                    'core_instance_id':self.instance_id,'policy_epoch':epoch},at=now)
            self.mobile._run(Capability.COMMIT,record)
            invalidate_console()
            if tuple(self.source_probe())!=self.source or time.time()>=self._tls_expires:raise AdmissionError()
            with lifecycle.lock:
                if lifecycle.admission_generation!=generation or lifecycle.phase is not NativePhase.FENCED:raise AdmissionError()
                self.operator_authentication=authentication
                self._auth_deadline=new_deadline
                lifecycle._phase=NativePhase.CAPACITY_ADMIN
            return dict(self.operator_auth_status(),state='READY',renewal='AUTHENTICATED')
        finally:
            if renewing:
                with lifecycle.lock:lifecycle._renewing-=1
            self._operator_renew_lock.release()

    def operator_request(self,peer_uid,value,*,invalidate_console=None):
        if self.foundation is not None:
            from .native_authority import CAPACITY_FIELDS
            if type(value) is dict and value.get('op') not in {*CAPACITY_FIELDS,'operator_renew'}:
                with self.foundation.lifecycle.operator_call(value.get('op')):
                    return self._operator_request(peer_uid,value,invalidate_console=invalidate_console)
        return self._operator_request(peer_uid,value,invalidate_console=invalidate_console)

    @native_producer
    def _operator_request(self,peer_uid,value,*,invalidate_console=None):
        """Called only by the private socket after kernel SO_PEERCRED lookup."""
        from runtime.memory_patch.persistence.ports import RecordKind
        from runtime.mobile_gateway import wire
        from runtime.mobile_gateway.service import plain
        if peer_uid!=self.uid:raise AdmissionError()
        if type(value) is not dict or type(value.get('op')) is not str:raise wire.MobileError(400)
        op=value['op']
        if value=={'op':'operator_auth_status'}:return self.operator_auth_status()
        if op=='operator_renew':return self.renew_operator(value,invalidate_console)
        if self.foundation is not None:
            from .native_authority import CAPACITY_FIELDS
            if op in CAPACITY_FIELDS:return self.foundation.controller.dispatch(peer_uid,value)
            self.foundation.lifecycle.require_ingress(op, request=value)
        owner=self.operator_principal()
        from .advisory import OPS as ADVISORY_OPS
        from .advisory import dispatch as advisory_dispatch
        if op in ADVISORY_OPS:return advisory_dispatch(self,owner,value)
        if op in ('worker_model_prepare','worker_model_approve','worker_model_readback'):
            from .model_qualification import dispatch
            return dispatch(self,owner,value)
        if op.startswith('github_'):
            from .github_write import _owner_reconcile, dispatch
            if self.foundation is not None and op=='github_write_reconcile':return _owner_reconcile(self,owner,value)
            return dispatch(self,owner,value)
        if op in ('budget_review','budget_approve'):
            from runtime.mobile_gateway.operator_chat import budget_dispatch
            return budget_dispatch(self,owner,value)
        if op in ('tool_read','tool_readback','tool_proposal','tool_read_prepare','tool_read_approve'):
            from .native_tools import dispatch
            return dispatch(self,owner,value)
        if op.startswith('chat_'):
            from runtime.mobile_gateway.operator_chat import dispatch
            return dispatch(self,owner,value)
        from runtime.mobile_gateway.pairing import OWNER_FIELDS, Pairing
        if op in OWNER_FIELDS:
            if self._offline_read_transport and op != 'pairing_list':
                from .native_authority import NativeAccessUse

                with self.foundation.access.capture(Capability.OWNER_APPROVAL, use=NativeAccessUse.CONTROL) as capture:
                    return Pairing(self.mobile).owner(capture.principal, value, capture=capture)
            return Pairing(self.mobile).owner(owner,value)
        fields={'settings':{'op'},'status':{'op'},'enroll':{'op','request_id','device_spki'},'revoke':{'op','device_spki'}}
        if op not in fields or set(value)!=fields[op]:raise wire.MobileError(400)
        if op=='settings':return self.public_settings()
        if op=='enroll':
            key=value['device_spki'];wire.public_key(key)
            code=self.mobile.issue_enrollment(owner,key,ttl=300,native_request_id=value['request_id'])
            return {'enrollment_code':code,'expires_in_seconds':300,'device_id':wire.digest(wire.unbase64(key)),
                'request_id':value['request_id'],'source_sha':self.source[0]}
        if op=='revoke':
            wire.public_key(value['device_spki']);device=wire.digest(wire.unbase64(value['device_spki']))
            if self.mobile._get('mobile-device-'+device) is not None:
                return Pairing(self.mobile).owner(owner,{'op':'pairing_revoke','device_id':device})
            now=int(self.mobile.clock())
            def revoke(tx):
                count=0
                for row in tx.scan(RecordKind.OPERATION,limit=128,states=('MOBILE_SESSION',)):
                    if row.payload['device_id']==device and not row.payload['revoked']:
                        data=plain(row.payload);data.pop('schema');data['revoked']=True
                        self.mobile._record(tx,row.record_id,data,row,at=now);count+=1
                return count
            return {'revoked_sessions':self.mobile._run(Capability.COMMIT,revoke),'device_id':device}
        def inspect(tx):
            sessions=tx.scan(RecordKind.OPERATION,limit=128,states=('MOBILE_SESSION',))
            observations=tx.scan(RecordKind.OPERATION,limit=128,states=('MOBILE_OBSERVATION',))
            sessions=[r for r in sessions if r.payload.get('core_instance_id')==self.instance_id]
            observations=sorted((r for r in observations if r.payload.get('core_instance_id')==self.instance_id),
                key=lambda r:r.payload['proof']['issued_at'],reverse=True)
            return {'sessions':[{k:r.payload[k] for k in ('device_id','session_id','expires_at','revoked','nonce_count')}
                for r in sessions[:8]],'history_truncated':len(sessions)>8 or len(observations)>8,
                'observations':[{'proof':plain(r.payload['proof']),'signature':r.payload['signature']}
                    for r in observations[:8]]}
        from .native_tools import registry
        return {**self.public_settings(),**self.mobile._run(Capability.READ,inspect), 'components':registry(self)}

    def _close_native(self):
        """One cleanup owner; uncertain stages are readback-only thereafter."""
        from .native_authority import NativePhase
        token=object()
        with self._native_close_lock:
            if self._closed:return {'status':'CLOSED','closed':True}
            if self._native_close_uncertain:return {'status':'QUARANTINED','closed':False}
            if self._native_close_owner is not None:return {'status':'DRAINING','closed':False}
            self._native_close_owner=token
        foundation=self.foundation
        lease_only=self._native_initialization_stage=='LEASE_ONLY'
        try:
            if not lease_only and (foundation is None or not foundation.lifecycle.drain()):
                return {'status':'QUARANTINED','closed':False}
            stages = () if lease_only else ('CODING', 'BROKER', 'MISSIONS', 'RUNTIME', 'RUNNER', 'CORE')
            if self._transport_gate is not None:
                stages += ('TRANSPORT_GATE',)
            stages += ('LEASE',)
            for stage in stages:
                with self._native_close_lock:
                    if self._native_close_steps.get(stage)=='CLOSED':continue
                    self._native_close_steps[stage]='ATTEMPTING'
                try:
                    if stage=='CODING':
                        if getattr(self, 'coding_tasks', None) is not None:
                            if not self.coding_tasks.close().drained:
                                return {'status':'QUARANTINED','closed':False}
                    elif stage=='BROKER':
                        if getattr(self, 'broker', None) is not None:self.broker.close()
                    elif stage=='MISSIONS':
                        self.missions.close()
                        if any(worker.is_alive() for worker in self.missions._workers.values()):
                            with self._native_close_lock:
                                self._native_close_steps[stage]='UNKNOWN';self._native_close_uncertain=True
                            with foundation.lifecycle.lock:foundation.lifecycle._phase=NativePhase.QUARANTINED
                            return {'status':'QUARANTINED','closed':False}
                    elif stage=='RUNTIME':self.runtime.close()
                    elif stage=='RUNNER':self.runner.close()
                    elif stage=='CORE':self.core.close()
                    elif stage=='TRANSPORT_GATE':self._transport_gate.close()
                    else:os.close(self._lease)
                except BaseException:
                    with self._native_close_lock:
                        self._native_close_steps[stage]='UNKNOWN';self._native_close_uncertain=True
                    if not lease_only:
                        with foundation.lifecycle.lock:foundation.lifecycle._phase=NativePhase.QUARANTINED
                    raise
                with self._native_close_lock:self._native_close_steps[stage]='CLOSED'
            if lease_only:
                with self._native_close_lock:self._closed=True
            else:
                with self._native_close_lock, foundation.lifecycle.lock:
                    self._closed=True;foundation.lifecycle._phase=NativePhase.CLOSED
            return {'status':'CLOSED','closed':True}
        finally:
            with self._native_close_lock:
                if self._native_close_owner is token:self._native_close_owner=None

    def close(self):
        if self._host_composition is not None:return self._close_native()
        if self._closed:return
        self._closed=True
        try:
            if hasattr(self,'missions'):self.missions.close()
        finally:
            try:
                if hasattr(self,'runner'):self.runner.close()
            finally:
                try:
                    if hasattr(self,'runtime'):self.runtime.close()
                    if hasattr(self,'core'):self.core.close()
                finally:os.close(self._lease)
