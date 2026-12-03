"""Offline scanner-boundary tests: no scanners, subprocess or AWS calls."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import contextlib
import io
from test_reproducibility import load

CHECK = load('static_findings', '.github/scripts/ci/check-static-findings.py')


class StaticFindingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name); self.source = self.root / 'terraform/main.tf'
        self.source.parent.mkdir(); self.source.write_text('resource "example" "one" {}\n')
        self.row = {'rule': {'name': 'old-rule', 'severity': 'warning'}, 'message': 'known warning',
                    'range': {'filename': 'terraform/main.tf', 'start': {'line': 1}, 'end': {'line': 1}}}
        self.report = {'issues': [self.row], 'errors': []}
        self.expected = CHECK.identities('tflint', self.report, self.root)
        self.baseline = {'findings': {'tflint': self.expected}}

    def test_known_nonzero_finding_exit_is_observed_not_suppressed(self):
        self.assertEqual(CHECK.inspect('tflint', 2, json.dumps(self.report), self.baseline, self.root), 1)

    def test_add_remove_and_duplicate_each_block(self):
        for rows in ([], [self.row, self.row], [dict(self.row, message='new warning')]):
            with self.subTest(rows=len(rows)), self.assertRaises(ValueError):
                CHECK.inspect('tflint', 2 if rows else 0, json.dumps({'issues': rows, 'errors': []}), self.baseline, self.root)

    def test_severity_and_source_changes_block(self):
        changed = copy.deepcopy(self.report); changed['issues'][0]['rule']['severity'] = 'error'
        with self.assertRaises(ValueError): CHECK.inspect('tflint', 2, json.dumps(changed), self.baseline, self.root)
        self.source.write_text('resource "example" "changed" {}\n')
        with self.assertRaises(ValueError): CHECK.inspect('tflint', 2, json.dumps(self.report), self.baseline, self.root)

    def test_execution_errors_malformed_json_and_empty_error_exit_block(self):
        for code, raw in ((1, json.dumps(self.report)), (2, '{}'), (2, 'not-json'),
                          (2, '{"issues":[],"errors":[]}'), (0, '{"issues":[],"errors":["failure"]}')):
            with self.subTest(code=code), self.assertRaises((ValueError, KeyError)):
                CHECK.inspect('tflint', code, raw, self.baseline, self.root)

    def test_windows_linux_paths_normalize_without_accepting_traversal(self):
        row = copy.deepcopy(self.row); row['range']['filename'] = r'C:\checkout\terraform\main.tf'
        self.assertEqual(CHECK.identities('tflint', {'issues': [row], 'errors': []}, self.root), self.expected)
        row['range']['filename'] = '/home/runner/work/repo/terraform/main.tf'
        self.assertEqual(CHECK.identities('tflint', {'issues': [row], 'errors': []}, self.root), self.expected)
        row['range']['filename'] = 'terraform/../outside.tf'
        with self.assertRaises(ValueError): CHECK.identities('tflint', {'issues': [row], 'errors': []}, self.root)

    def test_tfsec_identity_and_multiplicity_are_not_count_only(self):
        row = {'rule_id': 'AVD-example', 'severity': 'HIGH', 'resource': 'example.one', 'description': 'known',
               'location': {'filename': 'terraform/main.tf', 'start_line': 1, 'end_line': 1}}
        report = {'results': [row, row]}; baseline = {'findings': {'tfsec': CHECK.identities('tfsec', report, self.root)}}
        self.assertEqual(CHECK.inspect('tfsec', 1, json.dumps(report), baseline, self.root), 2)
        changed = copy.deepcopy(report); changed['results'][0]['resource'] = 'example.other'
        with self.assertRaises(ValueError): CHECK.inspect('tfsec', 1, json.dumps(changed), baseline, self.root)

    def test_failure_exposes_execution_diagnostic_but_still_blocks(self):
        result = SimpleNamespace(returncode=1, stdout=json.dumps({'issues': [{'message': 'x'*10000}],
            'errors': [{'message': 'missing declaration'}]}).encode(),
                                 stderr=b'configuration could not be loaded')
        captured = io.StringIO()
        with patch.object(CHECK.subprocess, 'run', return_value=result), \
             patch.dict(CHECK.os.environ, {'RUNNER_TEMP':str(self.root)}), \
             contextlib.redirect_stderr(captured), self.assertRaisesRegex(ValueError, 'execution failed'):
            CHECK.main(['tflint'])
        self.assertIn('configuration could not be loaded', captured.getvalue())
        self.assertIn('missing declaration', captured.getvalue())
        self.assertEqual((self.root/'tflint-scanner-stderr.log').read_bytes(), result.stderr)

    def test_diagnostic_is_bounded_and_redacts_credentials(self):
        key = 'AKIA' + 'A'*16
        result = SimpleNamespace(returncode=1, stdout=b'x'*10000,
                                 stderr=('password=not-a-real-secret\n'+key+'\n').encode())
        text = CHECK.failure_diagnostics('tflint', result)
        self.assertNotIn('not-a-real-secret', text)
        self.assertNotIn(key, text)
        self.assertIn('[REDACTED_ACCESS_KEY]', text)
        self.assertLess(len(text), 4300)

    def test_reviewed_exception_must_name_one_baseline_finding_with_its_reason(self):
        finding = self.expected[0]
        exception = dict(tool='tflint', approved='owner, 2026-11-28', reason='documented limitation',
                         reference='https://docs.aws.amazon.com/example.html',
                         **{k: finding[k] for k in ('rule', 'file', 'resource', 'source_sha256')})
        baseline = dict(self.baseline, reviewed_exceptions=[exception])
        self.assertEqual(CHECK.inspect('tflint', 2, json.dumps(self.report), baseline, self.root), 1)
        self.assertEqual(CHECK.reviewed_exceptions('tflint', baseline), 1)
        self.assertEqual(CHECK.reviewed_exceptions('tfsec', baseline), 0)
        for changed in (dict(exception, rule='other-rule'), dict(exception, source_sha256='0' * 64),
                        dict(exception, reason=' '), dict(exception, reference='http://example.com'),
                        {k: v for k, v in exception.items() if k != 'approved'}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                CHECK.inspect('tflint', 2, json.dumps(self.report), dict(self.baseline, reviewed_exceptions=[changed]), self.root)
        # An exception cannot stand for a repeated identity.
        doubled = {'findings': {'tflint': self.expected * 2}, 'reviewed_exceptions': [exception]}
        with self.assertRaises(ValueError):
            CHECK.inspect('tflint', 2, json.dumps({'issues': [self.row, self.row], 'errors': []}), doubled, self.root)
