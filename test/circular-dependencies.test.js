import assert from 'node:assert/strict';
import test from 'node:test';
import dnsPacket from 'dns-packet';
import { cacheNameserverIPs, resolveServerIPs, resolveServerIPsDetailed } from '../index.js';

const root = '192.0.2.1';
const server = '192.0.2.2';
const nodata = { flags: dnsPacket.AUTHORITATIVE_ANSWER, rcode: 'NOERROR', answers: [] };
const answer = (name, type, data) => ({
    ...nodata, answers: [{ name, type, data, ttl: 60 }]
});
const referral = (zone, names, additionals = []) => ({
    flags: 0, rcode: 'NOERROR', answers: [],
    authorities: names.map(data => ({ name: zone, type: 'NS', data, ttl: 60 })),
    additionals
});

function makeQuery({ fallback = false, glue = false } = {}) {
    return async (name, ip, cache, type) => {
        if (ip === server) return type === 'A' ? answer(name, type, '192.0.2.10') : nodata;
        if (name === 'ns.a.test') {
            return referral('a.test', fallback ? ['ns.b.test', 'ns.good.test'] : ['ns.b.test'],
                glue ? [{ name: 'ns.b.test', type: 'A', data: server, ttl: 60 }] : []);
        }
        if (name === 'ns.b.test') return referral('b.test', ['ns.a.test']);
        if (name === 'ns.good.test') return type === 'A' ? answer(name, type, server) : nodata;
        return nodata;
    };
}

const cycle = [
    { zone: 'a.test', nsName: 'ns.b.test' },
    { zone: 'b.test', nsName: 'ns.a.test' }
];

test('reports mutual NS dependency while preserving the original API', async () => {
    const dependencies = { rootServers: [root], queryDirectlyUDP: makeQuery() };
    assert.deepEqual(await resolveServerIPsDetailed('NS.A.TEST.', dependencies), {
        addresses: null, circularDependencies: [cycle]
    });
    assert.equal(await resolveServerIPs('ns.a.test', dependencies), null);
});

test('reports an observed cycle even when another nameserver succeeds', async () => {
    const dependencies = { rootServers: [root], queryDirectlyUDP: makeQuery({ fallback: true }) };
    assert.deepEqual(await resolveServerIPsDetailed('ns.a.test', dependencies), {
        addresses: ['192.0.2.10'], circularDependencies: [cycle]
    });
});

test('usable glue or known addresses avoid the cycle', async () => {
    const queryDirectlyUDP = makeQuery({ glue: true });
    for (const extra of [{}, { knownAddresses: { 'ns.b.test': server } }]) {
        assert.deepEqual(await resolveServerIPsDetailed('ns.a.test', {
            rootServers: [root], queryDirectlyUDP: extra.knownAddresses ? makeQuery() : queryDirectlyUDP, ...extra
        }), { addresses: ['192.0.2.10'], circularDependencies: [] });
    }
});

test('detailed resolution does not hide a cycle behind cached IPs or concurrent requests', async () => {
    const dependencies = { rootServers: [root], queryDirectlyUDP: makeQuery() };
    cacheNameserverIPs('ns.a.test', ['192.0.2.50'], 60000, 'strict', dependencies);
    assert.deepEqual(await resolveServerIPs('ns.a.test', dependencies), ['192.0.2.50']);
    const results = await Promise.all([
        resolveServerIPsDetailed('ns.a.test', dependencies),
        resolveServerIPsDetailed('ns.a.test', dependencies)
    ]);
    assert.deepEqual(results, Array(2).fill({ addresses: null, circularDependencies: [cycle] }));
    assert.deepEqual(await resolveServerIPs('ns.a.test', dependencies), ['192.0.2.50']);
});

test('depth limits do not masquerade as cycles and self-dependencies are reported', async () => {
    const queryDirectlyUDP = makeQuery();
    assert.deepEqual(await resolveServerIPsDetailed('ns.a.test', {
        rootServers: [root], queryDirectlyUDP, resolutionLimits: { maxNsResolutionDepth: 1 }
    }), { addresses: null, circularDependencies: [] });
    const selfReferral = async () => referral('a.test', ['ns.a.test']);
    assert.deepEqual(await resolveServerIPsDetailed('ns.a.test', {
        rootServers: [root], queryDirectlyUDP: selfReferral
    }), {
        addresses: null, circularDependencies: [[{ zone: 'a.test', nsName: 'ns.a.test' }]]
    });
});

test('reports only the cyclic portion of a longer resolution path', async () => {
    const zones = {
        'ns.start.test': ['start.test', 'ns.a.test'],
        'ns.a.test': ['a.test', 'ns.b.test'],
        'ns.b.test': ['b.test', 'ns.a.test']
    };
    const queryDirectlyUDP = async name => {
        const [zone, nsName] = zones[name];
        return referral(zone, [nsName]);
    };
    assert.deepEqual(await resolveServerIPsDetailed('ns.start.test', {
        rootServers: [root], queryDirectlyUDP
    }), { addresses: null, circularDependencies: [cycle] });
});
