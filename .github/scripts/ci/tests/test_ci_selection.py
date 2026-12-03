"""Exercise real Git events, workflow job conditions and the actual result CLI."""
import importlib.util
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[4]
SCRIPT = ROOT / '.github/scripts/ci/select-checks.py'
spec = importlib.util.spec_from_file_location('ci_selection', SCRIPT)
selector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selector)
WORKFLOW = json.loads((ROOT / '.github/workflows/ci.yml').read_text())
JOBS = {'acceptance': 'e1-acceptance', 'app': 'app-ci',
        'hygiene': 'repo-hygiene', 'infra': 'infra-static'}
RESULT_JOBS = JOBS | {'readiness': 'offline-readiness'}


def workflow_jobs(selection, detection='success'):
    """Evaluate the actual supported workflow expressions, refusing other syntax."""
    selected = set()
    for gate, job in JOBS.items():
        expression = WORKFLOW['jobs'][job]['if']
        expected = "${{ always() && !cancelled() && (needs.detect-changes.result != 'success' || needs.detect-changes.outputs." + gate + " != 'false') }}"
        if expression != expected:
            raise AssertionError('Changed/unsupported job condition: ' + job)
        if detection != 'success' or selection.get(gate) is not False:
            selected.add(gate)
    return selected


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='e11-ci-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(('GIT_', 'AWS', 'GITHUB', 'CI_'))}
        self.env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_AUTHOR_NAME='CI Test', GIT_AUTHOR_EMAIL='ci@example.invalid',
                        GIT_COMMITTER_NAME='CI Test', GIT_COMMITTER_EMAIL='ci@example.invalid')
        self.git('init', '-q', '-b', 'main')
        self.git('config', 'core.autocrlf', 'false')
        self.git('config', 'commit.gpgsign', 'false')
        self.write('LICENSE')
        self.commit()

    def git(self, *args):
        result = subprocess.run(['git', '-c', 'core.fsmonitor=false', *args], cwd=self.root,
                                env=self.env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def write(self, name):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('fixture\n', encoding='utf-8')

    def commit(self):
        self.git('add', '-A')
        self.git('commit', '-qm', 'fixture')
        return self.git('rev-parse', 'HEAD')

    def event(self, base, head=None, **changes):
        actual = self.git('rev-parse', 'HEAD')
        return {'GITHUB_EVENT_NAME': 'push', 'GITHUB_SHA': actual,
                'GITHUB_REF': 'refs/heads/main', 'CI_BASE_SHA': base,
                'CI_HEAD_SHA': head or actual, **changes}

    def changed(self, name):
        base = self.git('rev-parse', 'HEAD')
        self.write(name)
        self.commit()
        return selector.select(self.root, self.event(base))

    def test_protected_script_selects_acceptance_without_scanners(self):
        self.assertEqual(workflow_jobs(self.changed('scripts/normal_delivery/delivery.py')),
                         {'acceptance', 'hygiene'})

    def test_selector_cli_outputs_feed_actual_job_conditions(self):
        base = self.git('rev-parse', 'HEAD')
        self.write('scripts/recovery/application.py'); self.commit()
        output = self.root / 'github-output'
        result = subprocess.run([sys.executable, '-I', '-B', str(SCRIPT)], cwd=self.root,
                                env=self.env | self.event(base) | {'GITHUB_OUTPUT': str(output)},
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        emitted = dict(line.split('=', 1) for line in output.read_text().splitlines())
        selection = json.loads(emitted['selection'])
        for gate in selector.GATES:
            self.assertEqual(emitted[gate], str(selection[gate]).lower())
        self.assertEqual(workflow_jobs(selection), {'acceptance', 'hygiene'})

    def test_complete_push_keeps_earlier_protected_change(self):
        base = self.git('rev-parse', 'HEAD')
        self.write('scripts/recovery/application.py'); self.commit()
        (self.root / 'LICENSE').write_text('later unrelated change\n'); self.commit()
        self.assertIn('acceptance', workflow_jobs(selector.select(self.root, self.event(base))))

    def test_authority_schema_configuration_and_specs(self):
        for name in ('ci/authority/source-inventory.json', 'ci/schemas/e1-qualification.schema.json',
                     'ci/new-contract/configuration.xyz', 'specs/iam-hardening/spec.md'):
            with self.subTest(name=name):
                self.assertIn('acceptance', workflow_jobs(self.changed(name)))

    def test_generated_target_modules(self):
        for env in ('dev', 'prod'):
            with self.subTest(env=env):
                self.assertEqual(workflow_jobs(self.changed('terraform/modules/target/' + env + '/apps/new.tf')),
                                 {'acceptance', 'hygiene', 'infra'})

    def test_security_root(self):
        self.assertIn('acceptance', workflow_jobs(self.changed('terraform/infra/security/authority.json')))

    def test_application_workflow_selects_its_gate(self):
        self.assertEqual(workflow_jobs(self.changed('.github/workflows/ci-dotnet.yml')),
                         {'acceptance', 'app', 'hygiene'})

    def test_orchestrator_and_unmapped_workflow_select_all(self):
        for name in ('ci.yml', 'future-validation.yml'):
            self.assertEqual(workflow_jobs(self.changed('.github/workflows/' + name)), set(selector.GATES))

    def test_composite_action(self):
        self.assertEqual(workflow_jobs(self.changed('.github/actions/new/action.yml')), set(selector.GATES))

    def test_selector_change_selects_all_affected_jobs(self):
        self.assertEqual(workflow_jobs(self.changed('.github/scripts/ci/select-checks.py')), set(selector.GATES))

    def test_protected_deletion(self):
        name = 'scripts/normal_delivery/deleted.py'
        self.write(name); base = self.commit()
        (self.root / name).unlink(); self.commit()
        self.assertIn('acceptance', workflow_jobs(selector.select(self.root, self.event(base))))

    def test_rename_out_of_protected_tree(self):
        name = 'scripts/normal_delivery/moved.py'
        self.write(name); base = self.commit()
        self.git('mv', name, 'README.md'); self.commit()
        self.assertIn('acceptance', workflow_jobs(selector.select(self.root, self.event(base))))

    def test_rename_into_protected_tree(self):
        base = self.git('rev-parse', 'HEAD')
        (self.root / 'scripts').mkdir()
        self.git('mv', 'LICENSE', 'scripts/new.xyz'); self.commit()
        self.assertIn('acceptance', workflow_jobs(selector.select(self.root, self.event(base))))

    def test_unknown_protected_file(self):
        self.assertIn('acceptance', workflow_jobs(self.changed('scripts/future-handler.xyz')))

    def test_unknown_root_path_selects_all(self):
        self.assertEqual(workflow_jobs(self.changed('future-input.xyz')), set(selector.GATES))

    def test_reviewed_guides_atlas_and_portfolio_keep_acceptance_and_hygiene(self):
        paths = (
            'docs/delivery.md', 'docs/interactive/CURRENT-INDEX.md', 'docs/CI-CD-REVIEW.md',
            'docs/interactive/TRACEABILITY-CURRENT.json', 'docs/interactive/source/ecs-trust.json',
            'docs/interactive/readable/ecs-trust.html', 'docs/interactive/evidence/current/390-overview.png',
            'portfolio/product/HOSTING.md', 'portfolio/product/app.mjs', 'portfolio/product/fonts/sora-regular.ttf',
            'portfolio/product/static-build-manifest.json', 'portfolio/product/evidence/1440-architecture.png',
            'portfolio/product/hosting/template.mjs', 'portfolio/product/hosting/publish.py',
        )
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(workflow_jobs(selector.classify([path])), {'acceptance', 'hygiene'})

    def test_unreviewed_docs_and_portfolio_paths_still_select_every_gate(self):
        for path in ('docs/new-guide.md', 'docs/interactive/source/new-diagram.json',
                     'docs/interactive/evidence/current/new-capture.png', 'docs/V2-STATIC-FINDINGS-20261105.json',
                     'docs/V2-TRUST-AND-THREATS.md', 'portfolio/product/new-module.mjs',
                     'portfolio/product/hosting/new-template.tf.json', 'portfolio/README.MD'):
            with self.subTest(path=path):
                selected = selector.classify([path])
                self.assertEqual(workflow_jobs(selected), set(selector.GATES))
                self.assertEqual(selected['reason'], 'unmapped-path')

    def test_reviewed_paths_preserve_mixed_validation_and_neighboring_operations(self):
        for path, expected in (
                ('demo-api/terragrunt-demo/Program.cs', {'acceptance', 'app', 'hygiene'}),
                ('terraform/live/dev/shared/new.tf', {'acceptance', 'hygiene', 'infra'}),
                ('operations/sql-backup/README.md', {'acceptance', 'app', 'hygiene'}),
                ('operations/sql-backup/recovery/future.py', {'acceptance', 'app', 'hygiene'}),
                ('operations/sql-backup/storage/future.tf', set(selector.GATES)),
                ('operations/integrations/ssm-diagnostic/future.py', set(selector.GATES)),
                ('scripts/nat/future.sh', {'acceptance', 'hygiene'}),
                ('ci/authority/source-inventory.json', {'acceptance', 'hygiene'})):
            with self.subTest(path=path):
                mixed = selector.classify(['docs/delivery.md', 'portfolio/product/app.mjs', path])
                self.assertEqual(workflow_jobs(mixed), expected)

    def test_reviewed_deletion_keeps_link_checks_and_rename_checks_both_paths(self):
        guide = 'docs/delivery.md'
        asset = 'portfolio/product/evidence/1440-architecture.png'
        self.write(guide)
        self.write(asset)
        base = self.commit()
        (self.root / guide).unlink()
        deleted = self.commit()
        self.assertEqual(workflow_jobs(selector.select(self.root, self.event(base))), {'acceptance', 'hygiene'})
        renamed = 'docs/interactive/evidence/current/unreviewed-capture.png'
        (self.root / renamed).parent.mkdir(parents=True)
        self.git('mv', asset, renamed)
        moved = self.commit()
        self.assertEqual(workflow_jobs(selector.select(self.root, self.event(deleted))), set(selector.GATES))
        self.git('mv', renamed, asset)
        self.commit()
        self.assertEqual(workflow_jobs(selector.select(self.root, self.event(moved))), set(selector.GATES))

    def test_reviewed_path_requires_non_executable_regular_file(self):
        path = 'portfolio/product/app.mjs'
        base = self.git('rev-parse', 'HEAD')
        self.write(path)
        self.git('add', '--', path)
        self.git('update-index', '--chmod=+x', '--', path)
        self.git('commit', '-qm', 'executable fixture')
        executable = self.git('rev-parse', 'HEAD')
        selection = selector.select(self.root, self.event(base))
        self.assertEqual(workflow_jobs(selection), set(selector.GATES))
        self.assertEqual(selection['reason'], 'uncertain-file-mode')
        self.git('update-index', '--chmod=-x', '--', path)
        self.git('commit', '-qm', 'mode change')
        selection = selector.select(self.root, self.event(executable))
        self.assertEqual(workflow_jobs(selection), set(selector.GATES))
        self.assertEqual(selection['reason'], 'uncertain-file-mode')
        for kind in ('120000', '160000'):
            with self.subTest(kind=kind):
                raw = f':100644 {kind} {"a" * 40} {"b" * 40} T\0{path}\0'.encode()
                with self.assertRaises(selector.Uncertain):
                    selector.changed_paths(raw)

    def test_historical_document_need_not_run_expensive_gates(self):
        self.assertEqual(workflow_jobs(self.changed('terraform/docs/case-study.md')), {'hygiene'})

    def test_application_source_retains_app_gate(self):
        self.assertEqual(workflow_jobs(self.changed('demo-api/terragrunt-demo/Controllers/DemoTextController.cs')), {'app'})

    def test_readiness_helpers_retain_app_and_acceptance(self):
        self.assertEqual(workflow_jobs(self.changed('scripts/ecs-readiness-gate.sh')),
                         {'acceptance', 'app', 'hygiene'})

    def test_missing_base_and_new_branch_select_all(self):
        for base in ('', '0' * 40, 'a' * 40):
            with self.subTest(base=base):
                self.assertEqual(workflow_jobs(selector.select(self.root, self.event(base))), set(selector.GATES))

    def test_shallow_history_selects_all(self):
        actual = self.git('rev-parse', 'HEAD')
        (self.root / '.git/shallow').write_text(actual + '\n')
        self.assertEqual(workflow_jobs(selector.select(self.root, self.event(actual))), set(selector.GATES))

    def test_checkout_identity_mismatch_fails_and_workflow_runs_gates(self):
        with self.assertRaises(ValueError):
            selector.select(self.root, self.event('', GITHUB_SHA='a' * 40))
        self.assertEqual(workflow_jobs({}, 'failure'), set(selector.GATES))

    def test_real_pull_request_merge_selects_protected_head(self):
        base = self.git('rev-parse', 'HEAD')
        self.git('checkout', '-qb', 'feature')
        self.write('scripts/recovery/application.py'); head = self.commit()
        self.git('checkout', '-q', 'main'); self.git('merge', '--no-ff', '-qm', 'merge', head)
        event = self.event(base, head, GITHUB_EVENT_NAME='pull_request', GITHUB_BASE_REF='main')
        self.assertEqual(workflow_jobs(selector.select(self.root, event)), {'acceptance', 'hygiene'})

    def test_ambiguous_pr_and_unsupported_event_select_all(self):
        base = self.git('rev-parse', 'HEAD')
        for event in ('pull_request', 'unknown'):
            self.assertEqual(workflow_jobs(selector.select(self.root, self.event(base, GITHUB_EVENT_NAME=event,
                                                                                           GITHUB_BASE_REF='main'))), set(selector.GATES))

    def test_malformed_and_linked_diff_never_earn_exemption(self):
        for raw in (b'broken', b':120000 120000 ' + b'a' * 40 + b' ' + b'b' * 40 + b' M\0README.md\0',
                    b':100644 100644 ' + b'a' * 40 + b' ' + b'b' * 40 + b' M\0bad\npath\0'):
            with self.assertRaises(selector.Uncertain):
                selector.changed_paths(raw)

    def test_existing_source_inventory_and_approved_contracts_select_acceptance(self):
        paths = json.loads((ROOT / 'ci/authority/source-inventory.json').read_text())['sources']
        paths = set(paths) | set(json.loads((ROOT / 'ci/authority/retirement.json').read_text())['approved_contract_sha256'])
        for name in paths:
            with self.subTest(name=name):
                self.assertIn('acceptance', workflow_jobs(selector.classify([name])))


class WorkflowTests(unittest.TestCase):
    def test_required_check_names_are_reserved_for_pull_requests(self):
        # A successful branch push must not satisfy a still-pending PR aggregate
        # on the same head SHA. Keep both GitHub-required contexts PR-exclusive.
        expressions = {
            'CI Validation': WORKFLOW['jobs']['validation']['name'],
            'CD Safety Validation': next(line.strip().removeprefix('name: ')
                for line in (ROOT / '.github/workflows/ci-cd-safety.yml').read_text().splitlines()
                if line.startswith('    name: ')),
        }
        for required, expression in expressions.items():
            with self.subTest(required=required):
                push = required.replace(' Validation', ' Push Validation')
                self.assertEqual(expression,
                    "${{ github.event_name == 'pull_request' && '" + required + "' || '" + push + "' }}")
                self.assertNotIn(push, expressions)

    def test_outer_triggers_and_exact_checkout(self):
        self.assertEqual(WORKFLOW['on'], {
            'pull_request': {
                'branches': ['develop', 'main'],
                'types': ['opened', 'synchronize', 'reopened', 'edited', 'ready_for_review'],
            },
            'push': {'branches': ['develop', 'main']},
        })
        checkout = WORKFLOW['jobs']['detect-changes']['steps'][0]
        self.assertEqual(checkout['with'], {'ref': '${{ github.sha }}', 'persist-credentials': False, 'fetch-depth': 0})
        self.assertEqual(WORKFLOW['jobs']['e1-acceptance']['steps'][0]['with'],
                         {'ref': '${{ github.sha }}', 'persist-credentials': False, 'fetch-depth': 0})
        self.assertTrue(all(output == '${{ steps.scope.outputs.' + name + ' }}'
                            for name, output in WORKFLOW['jobs']['detect-changes']['outputs'].items()))

    def verify_cli(self, selection, results, detection='success'):
        job = WORKFLOW['jobs']['validation']
        step = job['steps'][-1]
        self.assertEqual(job['if'], '${{ always() }}')
        self.assertEqual(step['run'], 'python3 -I -B .github/scripts/ci/select-checks.py --verify')
        self.assertEqual(step['env']['CI_SELECTION'], '${{ needs.detect-changes.outputs.selection }}')
        self.assertEqual(step['env']['CI_DETECTION'], '${{ needs.detect-changes.result }}')
        env = dict(os.environ, CI_SELECTION=json.dumps(selection), CI_DETECTION=detection, GITHUB_SHA='a' * 40)
        for gate, target in RESULT_JOBS.items():
            key = 'CI_RESULT_' + gate.upper()
            self.assertIn(target, job['needs'])
            self.assertEqual(step['env'][key], '${{ needs.' + target + '.result }}')
            env[key] = results[gate]
        return subprocess.run([sys.executable, '-I', '-B', str(SCRIPT), '--verify'], env=env,
                              capture_output=True, text=True, timeout=20)

    def test_failed_skipped_cancelled_or_missing_selected_gate_cannot_pass(self):
        selected = selector.all_gates('fixture') | {'actual_sha': 'a' * 40}
        for gate in RESULT_JOBS:
            for result in ('failure', 'skipped', 'cancelled', '', 'unknown'):
                with self.subTest(gate=gate, result=result):
                    outcomes = dict.fromkeys(RESULT_JOBS, 'success') | {gate: result}
                    process = self.verify_cli(selected, outcomes)
                    self.assertNotEqual(process.returncode, 0)
                    self.assertIn('CI_REQUIRED_RESULT_MISSING_OR_FAILED: ' + gate, process.stderr)

    def test_valid_selection_and_legitimate_skips(self):
        selection = selector.classify(['demo-api/terragrunt-demo/Program.cs']) | {'actual_sha': 'a' * 40}
        outcomes = {g: 'success' if selection[g] else 'skipped' for g in selector.GATES}
        outcomes['readiness'] = 'success'
        self.assertEqual(self.verify_cli(selection, outcomes).returncode, 0)
        outcomes['acceptance'] = 'success'  # Unexpected execution cannot masquerade as the recorded selection.
        self.assertNotEqual(self.verify_cli(selection, outcomes).returncode, 0)

    def test_failed_detection_or_invalid_selection_cannot_pass(self):
        selected = selector.all_gates('fixture') | {'actual_sha': 'a' * 40}
        outcomes = dict.fromkeys(RESULT_JOBS, 'success')
        for detection in ('failure', 'skipped', 'cancelled', ''):
            self.assertNotEqual(self.verify_cli(selected, outcomes, detection).returncode, 0)
        for changed in ({}, {**selected, 'acceptance': 'false'}, {**selected, 'actual_sha': 'b' * 40}):
            self.assertNotEqual(self.verify_cli(changed, outcomes).returncode, 0)

    def test_actual_acceptance_command_failure_is_not_masked(self):
        job = WORKFLOW['jobs']['e1-acceptance']
        step = job['steps'][-1]
        self.assertEqual(step['run'], 'python3 -I -B scripts/tests/final_acceptance/gate.py --report-dir "$RUNNER_TEMP/e1-acceptance"')
        self.assertNotIn('continue-on-error', job)
        self.assertNotIn('continue-on-error', step)
        self.assertNotIn('if', step)
        selected = selector.classify(['scripts/normal_delivery/delivery.py']) | {'actual_sha': 'a' * 40}
        # Execute the actual workflow command/arguments over a failing stand-in,
        # just as the existing CD Safety runner tests use controlled processes.
        with tempfile.TemporaryDirectory(prefix='e11-failed-gate-') as directory:
            gate = Path(directory) / 'scripts/tests/final_acceptance/gate.py'
            gate.parent.mkdir(parents=True)
            gate.write_text('raise SystemExit(7)\n')
            process = subprocess.run([sys.executable, *shlex.split(step['run'])[1:]],
                                     cwd=directory, capture_output=True, timeout=20)
            self.assertEqual(process.returncode, 7)
        outcomes = {'acceptance': 'success' if process.returncode == 0 else 'failure',
                    'hygiene': 'success', 'app': 'skipped', 'infra': 'skipped', 'readiness': 'success'}
        self.assertNotEqual(self.verify_cli(selected, outcomes).returncode, 0)

    def test_offline_readiness_selection_and_result(self):
        job = WORKFLOW['jobs']['offline-readiness']
        self.assertEqual(job['needs'], 'detect-changes')
        self.assertEqual(job['if'],
                         "${{ always() && !cancelled() && (needs.detect-changes.result != 'success' || "
                         "needs.detect-changes.outputs.app != 'false' || "
                         "needs.detect-changes.outputs.hygiene != 'false') }}")
        cases = (
            ('demo-api/terragrunt-demo/Program.cs', True, False),
            ('docs/delivery.md', False, True),
            ('scripts/ecs-readiness-gate.sh', True, True),
            ('LICENSE', False, False),
        )
        for path, app, hygiene in cases:
            with self.subTest(path=path):
                selection = selector.classify([path]) | {'actual_sha': 'a' * 40}
                self.assertEqual((selection['app'], selection['hygiene']), (app, hygiene))
                outcomes = {gate: 'success' if selection[gate] else 'skipped' for gate in selector.GATES}
                outcomes['readiness'] = 'success' if app or hygiene else 'skipped'
                process = self.verify_cli(selection, outcomes)
                self.assertEqual(process.returncode, 0, process.stderr)
                outcomes['readiness'] = 'skipped' if app or hygiene else 'success'
                process = self.verify_cli(selection, outcomes)
                self.assertNotEqual(process.returncode, 0)
                self.assertIn('CI_REQUIRED_RESULT_MISSING_OR_FAILED: readiness', process.stderr)

    def test_offline_readiness_runs_intact_in_one_isolated_job(self):
        job = WORKFLOW['jobs']['offline-readiness']
        self.assertEqual(job['runs-on'], 'ubuntu-latest')
        self.assertEqual(job['permissions'], {'contents': 'read'})
        checkout, step = job['steps']
        self.assertEqual(checkout['uses'], WORKFLOW['jobs']['detect-changes']['steps'][0]['uses'])
        self.assertEqual(checkout['with'], {'ref': '${{ github.sha }}', 'persist-credentials': False})
        self.assertEqual(step['shell'], 'bash')
        self.assertNotIn('if', step)
        script = 'scripts/tests/run-offline-readiness-tests.sh'
        self.assertEqual(step['run'], 'set -euo pipefail\n'
                         '/usr/bin/env -i HOME=/tmp PATH=/usr/bin:/bin BASH_ENV= ENV= \\\n'
                         '  /bin/bash --noprofile --norc ' + script)
        self.assertEqual(json.dumps(WORKFLOW).count(script), 1)
        for workflow in ('ci-dotnet.yml', 'ci-repo-hygiene.yml'):
            with self.subTest(workflow=workflow):
                self.assertNotIn(script, (ROOT / '.github/workflows' / workflow).read_text())

    def test_acceptance_runs_once_and_standalone_static_callers_preserved(self):
        self.assertIs(WORKFLOW['jobs']['infra-static']['with']['run_acceptance'], False)
        static = (ROOT / '.github/workflows/ci-terragrunt.yml').read_text()
        self.assertIn('      run_acceptance:', static)
        self.assertIn('        default: true', static)
        self.assertIn('      - name: Final E1 repository acceptance\n        if: inputs.run_acceptance', static)

    def test_static_formatting_delegates_only_to_selected_hygiene(self):
        jobs = WORKFLOW['jobs']
        self.assertEqual(jobs['infra-static']['with']['run_format'],
                         "${{ needs.detect-changes.result != 'success' || needs.detect-changes.outputs.hygiene != 'true' }}")
        self.assertIn('repo-hygiene', jobs['validation']['needs'])
        workflows = ROOT / '.github/workflows'
        static = (workflows / 'ci-terragrunt.yml').read_text()
        hygiene = (workflows / 'ci-repo-hygiene.yml').read_text()
        self.assertRegex(static, r'(?m)^      run_format:\n[^\n]*\n        required: false\n        type: boolean\n        default: true$')
        self.assertIn("fetch-depth: ${{ inputs.run_acceptance && '0' || '1' }}", static)
        self.assertIn('      - name: Terraform fmt\n        if: inputs.run_format\n'
                      '        run: terraform fmt -check -recursive terraform/', static)
        self.assertIn('      - name: Terraform fmt\n        run: terraform fmt -check -recursive\n', hygiene)
        terragrunt = '        run: terragrunt hcl format --check --working-dir terraform/live'
        self.assertIn('      - name: Terragrunt HCL fmt\n        if: inputs.run_format\n' + terragrunt, static)
        self.assertIn('      - name: Terragrunt HCL fmt\n' + terragrunt, hygiene)

    def test_app_reuses_lock_contract_tests_only_after_successful_detection(self):
        jobs = WORKFLOW['jobs']
        self.assertEqual(jobs['app-ci']['with']['run_lock_checks'], "${{ needs.detect-changes.result != 'success' }}")
        self.assertIn('python3 -I -B -m unittest discover -s .github/scripts/ci/tests -v',
                      [step.get('run') for step in jobs['detect-changes']['steps']])
        app = (ROOT / '.github/workflows/ci-dotnet.yml').read_text()
        self.assertRegex(app, r'(?m)^      run_lock_checks:\n[^\n]*\n        required: false\n        type: boolean\n        default: true$')
        self.assertIn('      - name: Validate dependency lock contracts (offline)\n'
                      '        if: inputs.run_lock_checks\n'
                      '        run: python3 -I -B -m unittest discover -s .github/scripts/ci/tests -p test_dotnet_locks.py -v', app)

    def test_cd_safety_application_readiness_and_shell_helpers_preserved(self):
        self.assertEqual(WORKFLOW['jobs']['app-ci']['uses'], './.github/workflows/ci-dotnet.yml')
        app = (ROOT / '.github/workflows/ci-dotnet.yml').read_text()
        self.assertIn('dotnet test', app)
        self.assertIn('docker run --rm demo-api-ci:latest readiness-probe --check-capability', app)
        safety = (ROOT / '.github/workflows/ci-cd-safety.yml').read_text()
        self.assertIn('branches: [develop, main]', safety)
        self.assertIn('  push:\n    branches: [develop, main]', safety)
        self.assertNotIn('paths:', safety)
        self.assertIn('bash .github/scripts/cd/tests/test-safety-workflow.sh', safety)
        self.assertIn('for suite in detect-scope resolve-terragrunt-layers validate-infra-gate', safety)
        hygiene = (ROOT / '.github/workflows/ci-repo-hygiene.yml').read_text()
        self.assertEqual(hygiene.count('.github/scripts/cd/*.sh .github/scripts/cd/tests/*.sh'), 2)

    def test_validation_jobs_have_no_aws_credentials_or_deployment_permissions(self):
        self.assertEqual(WORKFLOW['permissions'], {'contents': 'read'})
        self.assertNotIn('pull_request_target', WORKFLOW['on'])
        raw = json.dumps(WORKFLOW)
        for forbidden in ('id-token', 'configure-aws-credentials', 'role-to-assume', 'continue-on-error'):
            self.assertNotIn(forbidden, raw)



class SqlBackupSelectionTests(unittest.TestCase):
    def test_sql_backup_code_tests_config_and_scheduling_run_app_acceptance_hygiene(self):
        for path in ('operations/sql-backup/SqlBackup/NativeSql.cs',
                     'operations/sql-backup/SqlBackup.Tests/ProtocolTests.cs',
                     'operations/sql-backup/sql-backup.timer.in',
                     'operations/sql-backup/sql-backup.service.in'):
            selected = selector.classify([path])
            self.assertTrue(all(selected[g] for g in ('app', 'acceptance', 'hygiene')))
            self.assertFalse(selected['infra'])

    def test_sql_incident_detector_and_simulations_run_app_acceptance_hygiene(self):
        for path in ('operations/sql-recovery/SqlIncidentDetector/Probe.cs',
                     'operations/sql-recovery/SqlIncidentDetector.Tests/DetectionTests.cs',
                     'operations/sql-recovery/test_sql_incident_coordinator.py'):
            selected = selector.classify([path])
            self.assertTrue(all(selected[g] for g in ('app', 'acceptance', 'hygiene')))
            self.assertFalse(selected['infra'])
            self.assertEqual('complete-path-classification', selected['reason'])

    def test_recovery_adapter_paths_select_actual_explicit_suite_job(self):
        for path in ('operations/sql-backup/recovery/recovery_adapter.py',
                     'operations/sql-backup/recovery/tls_steps.py',
                     'operations/sql-backup/recovery/test_same_az.py',
                     'operations/sql-backup/recovery/test_producer_control.py',
                     'operations/sql-backup/recovery/sql-recovery-volume.ssm.json'):
            selected = selector.classify([path])
            self.assertIn('hygiene', workflow_jobs(selected))
        hygiene = (ROOT / '.github/workflows/ci-repo-hygiene.yml').read_text()
        self.assertIn('run: python3 -I -B scripts/tests/run_recovery_ci.py', hygiene)
        self.assertNotIn('scripts/tests/run_recovery_ci.py --list', hygiene)

    def test_future_sql_backup_iac_cannot_skip_infrastructure_gate(self):
        for path in ('operations/sql-backup/bucket.tf', 'operations/sql-backup/config.tf.json'):
            self.assertTrue(all(selector.classify([path])[g] for g in selector.GATES))

class RecoveryRunnerTests(unittest.TestCase):
    def invoke_fixture(self, body):
        from contextlib import redirect_stdout, redirect_stderr
        from unittest.mock import patch
        import io
        spec = importlib.util.spec_from_file_location('recovery_ci', ROOT / 'scripts/tests/run_recovery_ci.py')
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        with tempfile.TemporaryDirectory(prefix='ecs-runner-contract-') as directory:
            path = Path(directory)
            if body is not None:
                (path / 'test_fixture.py').write_text(body, encoding='utf-8')
            with patch.object(runner, 'RECOVERY', path), patch.object(runner, 'SUITES', ('test_fixture.py',)), \
                 patch.object(sys, 'argv', ['run_recovery_ci.py']), \
                 patch.object(runner, 'POSIX', True), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return runner.main()

    def test_zero_skipped_and_failed_suites_cannot_report_pass(self):
        bodies = [None,
                  'import unittest\nclass T(unittest.TestCase):\n @unittest.skip("fixture")\n def test_skip(self): pass\n',
                  'import unittest\nclass T(unittest.TestCase):\n def test_failure(self): self.fail("fixture")\n']
        for body in bodies:
            with self.subTest(body=body):
                self.assertNotEqual(self.invoke_fixture(body), 0)

    def test_discovered_success_is_actually_executed(self):
        self.assertEqual(self.invoke_fixture('import unittest\nclass T(unittest.TestCase):\n def test_success(self): self.assertTrue(True)\n'), 0)


if __name__ == '__main__':
    unittest.main()
