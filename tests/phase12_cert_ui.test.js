const test = require('node:test');
const assert = require('node:assert/strict');

const { summarizeAgentCertAlert, agentCertStatusText } = require('../static/agents.js');

test('summarizeAgentCertAlert stays silent for healthy certificates', () => {
    assert.equal(summarizeAgentCertAlert([]), null);
    assert.equal(summarizeAgentCertAlert([
        { cert_name: 'landing', domain: 'vpn.example.com', status: 'valid', days: 65, last_renewal_status: 'issued_or_renewed' },
    ]), null);
});

test('summarizeAgentCertAlert highlights expiring, failed renewal, and expired states', () => {
    assert.deepEqual(
        summarizeAgentCertAlert([
            { cert_name: 'landing', domain: 'a.example.com', status: 'valid', days: 60, last_renewal_status: 'issued_or_renewed' },
            { cert_name: 'node-1', domain: 'b.example.com', status: 'expiring', days: 12, last_renewal_status: 'issued_or_renewed' },
        ]),
        { level: 'warn', label: '证书剩 12 天' },
    );

    assert.deepEqual(
        summarizeAgentCertAlert([
            { cert_name: 'landing', domain: 'a.example.com', status: 'expiring', days: 10, last_renewal_status: 'renewal_failed' },
        ]),
        { level: 'error', label: '证书续期失败' },
    );

    assert.deepEqual(
        summarizeAgentCertAlert([
            { cert_name: 'landing', domain: 'a.example.com', status: 'expired', days: -1, last_renewal_status: 'renewal_failed' },
        ]),
        { level: 'error', label: '证书已过期' },
    );
});

test('agentCertStatusText formats concise human-readable labels', () => {
    assert.equal(agentCertStatusText({ status: 'valid', days: 72 }), '正常 (72 天)');
    assert.equal(agentCertStatusText({ status: 'expiring', days: 8 }), '临期 (8 天)');
    assert.equal(agentCertStatusText({ status: 'expired', days: -2 }), '已过期');
    assert.equal(agentCertStatusText({ status: 'unverified', days: null }), '待校验');
});
