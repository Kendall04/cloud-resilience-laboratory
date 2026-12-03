"""Pause and resume of the confirmed writer's backup producer: one permitted SSM command each."""

import base64
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from test_same_az import ACCOUNT, CANDIDATE, EXPIRES, META, NOW, FakeDynamo, FakeEc2, FakeSsm, poll
from test_s3_backup import ACTIVE, BINDING, CONFIG, DESTINATION, PROMOTED, FakeS3, producer_request
from recovery_adapter import Admission, DynamoReceipts, RecoveryAdapter
from recovery_aws import AwsRecovery
import producer_steps


def control_request(operation, **changes):
    return producer_request(operation=operation, operationId='maintenance.attempt.' + operation, **changes)


class ProducerControlTests(unittest.TestCase):
    def setUp(self):
        self.ec2, self.ssm, self.ddb = FakeEc2(BINDING), FakeSsm(), FakeDynamo()
        self.admission = Admission('execution:maintenance', EXPIRES, BINDING, ACTIVE, None, None, CONFIG,
                                   producer=PROMOTED)
        self.grant = Mock(return_value=True)
        sts = SimpleNamespace(meta=META, get_caller_identity=lambda: {'Account': ACCOUNT})
        self.adapter = RecoveryAdapter(AwsRecovery(self.ec2, self.ssm, sts, FakeS3()),
                                       DynamoReceipts(self.ddb, 'table-arn'), lambda _: self.admission, self.grant,
                                       clock=lambda: NOW)

    def host(self, ssm='Success', **receipt):
        value = {'instanceId': CANDIDATE, 'volumeId': DESTINATION, 'generation': 5, **receipt}
        self.ssm.complete(ssm, value)

    def binding(self):
        return json.loads(base64.b64decode(self.ssm.arguments[-1]['Parameters']['BindingBase64'][0]))

    def test_pause_is_one_effect_on_the_active_lineage_and_a_repeat_reads_the_receipt(self):
        value = control_request('pause_sql_backups')
        self.assertEqual(('IN_PROGRESS', 'AWAITING_READBACK'), tuple(self.adapter.invoke(value)[k] for k in ('status', 'code')))
        command = self.ssm.arguments[-1]
        self.assertEqual((['pause-backups'], ['-'], ['-']), (command['Parameters']['Action'],
                                                             command['Parameters']['ConfigBase64'],
                                                             command['Parameters']['ProbeBase64']))
        self.assertTrue(command['Comment'].startswith('sql-producer:'))
        self.assertEqual({'Generation': 5, 'InstanceId': CANDIDATE, 'ProvisioningId': 'attempt',
                          'DataVolumeId': DESTINATION, 'ActivatedUtc': PROMOTED.activated_at}, self.binding()['writer'])
        self.assertEqual(['pause-sql-backups'], [call.args[2] for call in self.grant.call_args_list])
        self.assertEqual(DESTINATION, self.grant.call_args.args[3]['dataVolumeId'])
        self.host(status='BACKUPS_PAUSED', producer='INHIBITED', lastJob='REMOTE_VERIFIED_CLEANUP_VERIFIED')
        done = self.adapter.invoke(poll(value))
        self.assertEqual(('SUCCEEDED', 'BACKUPS_PAUSED', 'INHIBITED'),
                         (done['status'], done['code'], done['result']['producer']))
        self.assertEqual(done, self.adapter.invoke(value))
        self.assertEqual(1, len(self.ssm.arguments))

    def test_an_active_job_is_a_settled_failure_that_keeps_the_producer_inhibited(self):
        value = control_request('pause_sql_backups')
        self.adapter.invoke(value)
        self.host('Failed', **{'status': 'FAILED', 'code': 'BACKUP_JOB_ACTIVE', 'producer': 'INHIBITED'})
        failed = self.adapter.invoke(poll(value))
        self.assertEqual(('FAILED', 'BACKUP_JOB_ACTIVE', 'INHIBITED'),
                         (failed['status'], failed['code'], failed['result']['producer']))
        self.assertEqual(1, len(self.ssm.arguments))

    def test_resume_restores_the_producer_without_replaying_a_backup(self):
        value = control_request('resume_sql_backups')
        self.adapter.invoke(value)
        self.assertEqual(['resume-backups'], self.ssm.arguments[-1]['Parameters']['Action'])
        self.host(status='BACKUPS_RESUMED', producer='ENABLED', lastJob='OPERATOR_RESUMED')
        done = self.adapter.invoke(poll(value))
        self.assertEqual(('SUCCEEDED', 'BACKUPS_RESUMED', 'ENABLED'),
                         (done['status'], done['code'], done['result']['producer']))

    def test_unclassified_or_mismatched_host_results_stay_unknown(self):
        value = control_request('resume_sql_backups')
        self.adapter.invoke(value)
        self.host('Failed', **{'status': 'UNKNOWN', 'code': 'BACKUP_RESUME_RESULT_UNKNOWN'})
        self.assertEqual(('UNKNOWN', 'HOST_COMMAND_RESULT_UNKNOWN'),
                         tuple(self.adapter.invoke(poll(value))[k] for k in ('status', 'code')))
        self.host(status='BACKUPS_RESUMED', producer='INHIBITED', lastJob='OPERATOR_RESUMED')
        self.assertEqual('SSM_HOST_RECEIPT_INVALID', self.adapter.invoke(poll(value))['code'])
        self.assertEqual(1, len(self.ssm.arguments))

    def test_control_requires_maintenance_on_the_active_writer_with_its_producer(self):
        for value, code in ((control_request('pause_sql_backups', mode='RECOVER', candidateGeneration=6),
                             'INVALID_START_SCOPE'),
                            (control_request('pause_sql_backups', input={'instanceId': CANDIDATE, 'volumeId': ACTIVE.root_volume_id}),
                             'ACTIVE_WRITER_REQUIRED')):
            with self.subTest(code=code):
                self.assertEqual(code, self.adapter.invoke(value)['code'])
        self.admission = Admission('execution:maintenance', EXPIRES, BINDING, ACTIVE, None, None, CONFIG)
        self.assertEqual('ACTIVE_WRITER_REQUIRED', self.adapter.invoke(control_request('resume_sql_backups'))['code'])
        self.grant.assert_not_called()
        self.assertEqual([], self.ssm.arguments)

    def test_document_admits_the_producer_actions(self):
        document = json.loads((Path(producer_steps.__file__).parent / 'sql-recovery-volume.ssm.json')
                              .read_text(encoding='utf-8'))
        allowed = document['parameters']['Action']['allowedValues']
        self.assertTrue({'pause-backups', 'resume-backups'} <= set(allowed))
        script = '\n'.join(document['mainSteps'][0]['inputs']['runCommand'])
        self.assertIn('start-backups|pause-backups|resume-backups) ;;', script)


if __name__ == '__main__':
    unittest.main()
