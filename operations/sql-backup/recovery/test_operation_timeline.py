import base64
import hashlib
import io
import json
import unittest
from unittest.mock import Mock

from test_same_az import (CANDIDATE, CONFIG, DATA, DEPLOYMENT, EXPIRES, FENCE, NOW, ORIGINAL, PROBE, TLS, FakeEc2,
                          poll, request)
from test_s3_backup import DESTINATION
import test_runtime_activation as activation
from test_runtime_activation import INIT, PLAN, SECRET, Harness, activated, initial_request, receipt
from recovery_adapter import Admission, digest, operation_timeline, request_key
from recovery_aws import Unavailable
from tls_steps import PLUGIN, TlsTransport

TIMINGS = {'startedAt': '2026-11-27T15:00:01.250Z', 'mode': 'EXECUTED', 'totalMs': 4100,
           'stepsMs': {'device': 900, 'storage': 3100}}
WINDOW = {'ExecutionStartDateTime': '2026-11-27T15:00:01.000Z', 'ExecutionEndDateTime': '2026-11-27T15:00:05.500Z'}


class TimelineTests(Harness):
    """The receipt timeline records each technical fact once, beside unchanged evidence."""

    def setUp(self):
        self.build(FakeEc2(), Admission('execution:incident', EXPIRES, DEPLOYMENT, ORIGINAL, FENCE, TLS, CONFIG,
                                        tls_plan=PLAN, probe_secret=PROBE))
        self.now = NOW

        def tick():
            # Every reading advances one millisecond, so recorded facts keep their order.
            self.now += 0.001
            return self.now

        self.adapter.clock = tick

    def row(self, value):
        return json.loads(self.ddb.items[request_key(value)]['receipt']['S'])

    def effects(self, value):
        return self.row(value)['timeline']['effects']

    def complete(self, payload=None, window=None, plugin=None):
        command = self.ssm.commands[-1]
        self.ssm.complete('Success', receipt=payload, command=command)
        self.ssm.invocations[command['CommandId']].update(window or {})
        if plugin:
            self.ssm.invocations[command['CommandId']]['PluginName'] = plugin
        return command

    def host_receipt(self, status='VOLUME_MOUNTED', **extra):
        return dict({'status': status, 'instanceId': 'i-' + '2' * 17, 'attemptId': 'attempt', 'volumeId': DATA,
                     'sourceKind': 'ORIGINAL_VOLUME'}, **extra)

    def launched(self):
        launch = request()
        self.ssm.online = False
        self.assertEqual('IN_PROGRESS', self.start(launch)['status'])
        for _ in range(2):
            self.assertEqual('AWAITING_READBACK', self.poll(launch)['code'])
        running = self.effects(launch)['launch-sql-candidate']['runningObservedAt']
        self.ssm.online = True
        done = self.poll(launch)
        self.assertEqual('SQL_INSTANCE_PREPARED', done['code'])
        return launch, running, done

    def test_launch_records_acknowledgement_running_online_and_a_fixed_duration(self):
        launch, running, done = self.launched()
        row = self.row(launch)
        fact = row['timeline']['effects']['launch-sql-candidate']
        requested = row['dispatches']['launch-sql-candidate']['requestedAt']
        self.assertEqual(running, fact['runningObservedAt'])
        self.assertTrue(requested < fact['acknowledgedAt'] < fact['runningObservedAt'] < fact['observedAt'] <=
                        row['timeline']['completedAt'])
        self.assertEqual({'launchTime': row['result']['launchTime']}, fact['confirmed'])
        self.assertEqual(done['completedAt'], self.start(launch)['completedAt'])
        self.now += 600
        replay = self.poll(launch)
        self.assertEqual((done['durationMs'], done['completedAt']), (replay['durationMs'], replay['completedAt']))
        self.assertEqual(row, self.row(launch))
        self.assertEqual(1, len([name for name, _ in self.ec2.invocations if name == 'run_instances']))

    def test_evidence_and_dispatch_fields_stay_as_the_coordinator_reads_them(self):
        launch, _, _ = self.launched()
        volume = request('prepare_recovery_volume')
        self.start(volume)
        self.poll(volume)
        for value in (launch, volume):
            row = self.row(value)
            self.assertEqual(row['requestSha256'], digest(row['request']))
            for action, observation in row['observations'].items():
                evidence = {key: item for key, item in observation.items() if key != 'evidenceSha256'}
                self.assertEqual({'action', 'effectSha256', 'result'}, set(evidence))
                self.assertEqual((action, row['dispatches'][action]['effectSha256'], digest(evidence)),
                                 (observation['action'], observation['effectSha256'], observation['evidenceSha256']))
            self.assertTrue(all(type(dispatch['requestedAt']) is float for dispatch in row['dispatches'].values()))

    def test_lost_acknowledgement_is_settled_by_readback_without_a_second_dispatch(self):
        self.launched()
        volume = request('prepare_recovery_volume')
        self.start(volume)
        self.assertEqual('ORIGINAL_ATTACHMENT_VERIFIED', self.poll(volume)['code'])
        self.ssm.lose = True
        self.assertEqual('UNKNOWN', self.start(volume)['status'])
        self.ssm.lose = False
        fact = self.effects(volume)['mount-original-volume']
        self.assertIn('unconfirmedAt', fact)
        self.assertNotIn('acknowledgedAt', fact)
        self.assertNotIn('completedAt', self.row(volume)['timeline'])
        self.complete(self.host_receipt(timings=TIMINGS), WINDOW)
        mounted = self.poll(volume)
        self.assertEqual('VOLUME_MOUNTED', mounted['code'])
        self.assertEqual(1, len([command for command in self.ssm.commands
                                 if command['Parameters']['Action'] == ['prepare-storage']]))
        effect = next(item for item in operation_timeline(self.row(volume))['effects']
                      if item['effect'] == 'mount-original-volume')
        self.assertEqual(('UNCONFIRMED', True, TIMINGS), (effect['acknowledgement'], effect['reconciledByReadback'],
                                                          effect['host']))
        self.assertEqual({'executionStartedAt': '2026-11-27T15:00:01Z', 'executionEndedAt': '2026-11-27T15:00:05.500000Z'},
                         effect['confirmed'])
        self.assertEqual(4500, effect['durationsMs']['execution'])
        self.assertNotIn('timings', mounted['result'])
        self.assertNotIn('hostTimings', mounted['result'])

    def test_an_unsaved_acknowledgement_never_changes_a_sent_effect(self):
        self.launched()
        volume = request('prepare_recovery_volume')
        put = self.ddb.put_item

        def throttled(**args):
            # The attachment's acknowledgement is the only write refused before it is stored.
            effects = json.loads(args['Item']['receipt']['S']).get('timeline', {}).get('effects', {})
            if 'attach-original-volume' in effects:
                raise TimeoutError()
            return put(**args)

        self.ddb.put_item = throttled
        sent = self.start(volume)
        self.ddb.put_item = put
        self.assertEqual(('IN_PROGRESS', 'AWAITING_READBACK'), (sent['status'], sent['code']))
        self.assertNotIn('timeline', self.row(volume))
        self.assertEqual('ORIGINAL_ATTACHMENT_VERIFIED', self.poll(volume)['code'])
        effect = operation_timeline(self.row(volume))['effects'][0]
        self.assertEqual(('attach-original-volume', 'NOT_RECORDED', True),
                         (effect['effect'], effect['acknowledgement'], effect['reconciledByReadback']))
        self.assertEqual(1, len([name for name, _ in self.ec2.invocations if name == 'attach_volume']))

    def test_host_timings_are_optional_bounded_and_never_estimated(self):
        self.launched()
        volume = request('prepare_recovery_volume')
        self.start(volume)
        self.poll(volume)
        self.start(volume)
        self.complete(self.host_receipt(timings=dict(TIMINGS, mode='GUESSED')))
        self.assertEqual(('UNKNOWN', 'SSM_HOST_RECEIPT_INVALID'), (self.poll(volume)['status'], self.poll(volume)['code']))
        self.complete(self.host_receipt(timings=dict(TIMINGS, stepsMs={'storage': -1})))
        self.assertEqual('SSM_HOST_RECEIPT_INVALID', self.poll(volume)['code'])
        self.complete(self.host_receipt())
        self.assertEqual('VOLUME_MOUNTED', self.poll(volume)['code'])
        fact = self.effects(volume)['mount-original-volume']
        self.assertNotIn('host', fact)
        self.assertNotIn('confirmed', fact)
        effect = next(item for item in operation_timeline(self.row(volume))['effects']
                      if item['effect'] == 'mount-original-volume')
        self.assertEqual({'untilAcknowledged', 'untilObserved'}, set(effect['durationsMs']))

    def test_failed_blocked_and_unknown_keep_their_meaning(self):
        error = Exception('capacity')
        error.response = {'Error': {'Code': 'InsufficientInstanceCapacity'}, 'ResponseMetadata': {'RequestId': 'aws-1'}}
        self.ec2.run_instances = Mock(side_effect=error)
        launch = request()
        failed = self.start(launch)
        self.assertEqual(('FAILED', 'CAPACITY_UNAVAILABLE'), (failed['status'], failed['code']))
        fact = self.effects(launch)['launch-sql-candidate']
        self.assertTrue(fact['acknowledgedAt'] < fact['observedAt'] <= self.row(launch)['timeline']['completedAt'])
        self.assertEqual(failed['completedAt'], self.poll(launch)['completedAt'])
        self.build(FakeEc2(), self.admission)
        self.ec2.management_ingress = [{'IpProtocol': 'tcp', 'FromPort': 1433, 'ToPort': 1433}]
        blocked = self.start(request())
        self.assertEqual(('BLOCKED', 'CANDIDATE_GROUP_NOT_ISOLATED'), (blocked['status'], blocked['code']))
        # A refusal before any effect is not a recorded outcome: there is no effect and no completion.
        self.assertNotIn('completedAt', blocked)
        self.assertNotIn('timeline', self.row(request()))
        self.assertEqual(('IN_PROGRESS', [], None), (operation_timeline(self.row(request()))['status'],
                                                    operation_timeline(self.row(request()))['effects'],
                                                    operation_timeline(self.row(request()))['completedAt']))

    def test_issuer_code_is_kept_while_the_issuance_stays_unknown(self):
        self.launched()
        volume = request('prepare_recovery_volume')
        self.start(volume)
        self.poll(volume)
        self.start(volume)
        self.complete()
        self.poll(volume)
        tls = dict(request('recover_database'), operation='provision_sql_tls',
                   operationId='incident.attempt.provision_sql_tls', input={'instanceId': 'i-' + '2' * 17, 'volumeId': DATA})
        self.start(tls)
        scope = receipt(self.ssm.commands[-1])
        self.complete({'bindingSha256': digest(scope), 'status': 'CSR_PREPARED',
                       'csrSha256': hashlib.sha256(b'fixture-csr').hexdigest(),
                       'csrDer': base64.b64encode(b'fixture-csr').decode()}, WINDOW, PLUGIN)
        self.assertEqual('TLS_CSR_VERIFIED', self.poll(tls)['code'])
        self.assertEqual({'executionStartedAt', 'executionEndedAt'}, set(self.effects(tls)['prepare-sql-csr']['confirmed']))
        refused = Unavailable('TLS_ISSUER_RESULT_UNKNOWN')
        refused.remote_code = 'TLS_LEASE_OR_DISPATCH_MISMATCH'
        self.transport.issue.side_effect = refused
        self.transport.receipt.return_value = None
        self.assertEqual('UNKNOWN', self.start(tls)['status'])
        fact = self.effects(tls)['issue-sql-certificate']
        self.assertEqual(('TLS_LEASE_OR_DISPATCH_MISMATCH', False), (fact['remoteCode'], 'acknowledgedAt' in fact))
        self.assertNotIn('completedAt', self.row(tls)['timeline'])
        self.transport.receipt.return_value = {'bindingSha256': digest(scope),
                                                'csrSha256': hashlib.sha256(b'fixture-csr').hexdigest(),
                                                'certificateDer': 'bGVhZg==', 'rootDer': 'cm9vdA==',
                                                'notAfter': '2027-02-24T15:00:00Z'}
        self.assertEqual('TLS_CERTIFICATE_ISSUED', self.poll(tls)['code'])
        effect = next(item for item in operation_timeline(self.row(tls))['effects']
                      if item['effect'] == 'issue-sql-certificate')
        self.assertEqual(('UNCONFIRMED', True, 'TLS_LEASE_OR_DISPATCH_MISMATCH'),
                         (effect['acknowledgement'], effect['reconciledByReadback'], effect['remoteCode']))
        self.transport.issue.assert_called_once()

    def test_transport_keeps_only_a_bounded_issuer_code(self):
        client = Mock(meta=Mock(config=Mock(retries={'total_max_attempts': 1})))
        for payload, code in (({'status': 'BLOCKED', 'code': 'TLS_AUTHORIZATION_REQUIRED'}, 'TLS_AUTHORIZATION_REQUIRED'),
                              ({'status': 'UNKNOWN', 'code': 'lower case'}, None), ({'status': 'BLOCKED'}, None)):
            client.invoke.return_value = {'StatusCode': 200, 'Payload': io.BytesIO(json.dumps(payload).encode())}
            with self.subTest(payload=payload), self.assertRaises(Unavailable) as raised:
                TlsTransport(client, Mock(), 'table').issue('arn', {})
            self.assertEqual(code, raised.exception.remote_code)

    def test_projection_correlates_without_parameters_or_secret_material(self):
        self.launched()
        volume = request('prepare_recovery_volume')
        self.start(volume)
        self.poll(volume)
        self.start(volume)
        self.complete(self.host_receipt(timings=TIMINGS), WINDOW)
        self.poll(volume)
        view = operation_timeline(self.row(volume))
        self.assertEqual({'environment': 'dev', 'incidentId': 'incident', 'attemptId': 'attempt',
                          'operation': 'prepare_recovery_volume', 'mode': 'RECOVER', 'activeGeneration': 4,
                          'candidateGeneration': 5, 'provisioningId': 'attempt', 'volumeId': DATA,
                          'sourceKind': 'ORIGINAL_VOLUME', 'sourceRef': ORIGINAL.source_ref,
                          'status': 'SUCCEEDED', 'code': 'VOLUME_MOUNTED'},
                         {key: view[key] for key in ('environment', 'incidentId', 'attemptId', 'operation', 'mode',
                                                     'activeGeneration', 'candidateGeneration', 'provisioningId',
                                                     'volumeId', 'sourceKind', 'sourceRef', 'status', 'code')})
        self.assertEqual(['attach-original-volume', 'mount-original-volume'], [item['effect'] for item in view['effects']])
        self.assertEqual({'sourceKind': 'ORIGINAL_VOLUME', 'consistency': 'EBS_CRASH_CONSISTENT_AT_FENCE',
                          'sourceTerminationObservedAt': FENCE.termination_observed_at}, view['recoveryPoint'])
        self.assertEqual(view['durationMs'], int((self.row(volume)['timeline']['completedAt'] -
                                                  self.row(volume)['started']) * 1000))
        text = json.dumps(view)
        for forbidden in ('Parameters', 'BindingBase64', 'ConfigBase64', 'ProbeBase64', 'sql-health-probe', 'params'):
            self.assertNotIn(forbidden, text)


class ModeTimelineTests(Harness):
    """Projections of the first-writer chain and of a maintenance effect on the registered writer."""

    def row(self, value):
        return json.loads(self.ddb.items[request_key(value)]['receipt']['S'])

    def test_initialization_reports_its_decision_and_no_recovered_point(self):
        # Reuse the first-writer fixture without collecting its tests again.
        activation.InitialWriterTests.setUp(self)
        activation.InitialWriterTests.prepared(self)
        view = operation_timeline(self.row(initial_request('prepare_recovery_volume')))
        self.assertEqual(('INITIALIZE', 'EMPTY_DATABASE', INIT.source_ref, 'attempt', DESTINATION),
                         (view['mode'], view['sourceKind'], view['sourceRef'], view['provisioningId'], view['volumeId']))
        self.assertEqual({'sourceKind': 'EMPTY_DATABASE', 'sourceRef': INIT.source_ref,
                          'decisionRef': INIT.decision_ref}, view['recoveryPoint'])
        self.assertEqual({'create-empty-volume', 'attach-empty-volume', 'mount-empty-volume'},
                         {effect['effect'] for effect in view['effects']})
        created = next(effect for effect in view['effects'] if effect['effect'] == 'create-empty-volume')
        self.assertEqual({'createTime'}, set(created['confirmed']))

    def test_maintenance_names_the_registered_writer_and_no_recovery_source(self):
        activation.FirstWriterActivationTests.setUp(self)
        self.assertEqual('IN_PROGRESS', self.start(self.value)['status'])
        running = operation_timeline(self.row(self.value))
        self.assertEqual((None, self.writer.source_ref, 'attempt', 'IN_PROGRESS'),
                         (running['sourceKind'], running['sourceRef'], running['provisioningId'], running['status']))
        command = self.ssm.commands[-1]
        steps = dict(TIMINGS, mode='VERIFIED', stepsMs={'secret': 3, 'preflight': 40, 'admission': 120})
        self.ssm.complete('Success', receipt=dict(activated(receipt(command)), timings=steps), command=command)
        self.assertEqual('SQL_RUNTIME_ACTIVATED', self.poll(self.value)['code'])
        view = operation_timeline(self.row(self.value))
        self.assertEqual((None, CANDIDATE, DESTINATION, 'SUCCEEDED'),
                         (view['sourceKind'], view['instanceId'], view['volumeId'], view['status']))
        self.assertNotIn('recoveryPoint', view)
        self.assertEqual([('activate-sql-runtime', steps)], [(effect['effect'], effect['host']) for effect in view['effects']])
        self.assertNotIn(SECRET['secretArn'], json.dumps(view))
        self.assertNotIn('timings', self.poll(self.value)['result'])


if __name__ == '__main__':
    unittest.main()
