// dns-self-resolver
// フルサービスリゾルバ (OS のスタブリゾルバ) には依存せず、ルートサーバーから自前で
// DNS の問い合わせ・NS 名前解決・グルー(bailiwick)判定を行うための共通ユーティリティ。
// dns-delegation-check / dnssec-validator など、DNS を自前で辿るツール間で重複していたロジックを集約したもの。

import net from 'net';
import os from 'os';
import dgram from 'dgram';
import { randomBytes, randomInt } from 'crypto';
import dnsPacket from 'dns-packet';

const NON_PUBLIC_IPV4 = new net.BlockList();
[
    ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
    ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
    ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
    ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
].forEach(([address, prefix]) => NON_PUBLIC_IPV4.addSubnet(address, prefix, 'ipv4'));
const GLOBAL_UNICAST_IPV6 = new net.BlockList();
GLOBAL_UNICAST_IPV6.addSubnet('2000::', 3, 'ipv6');
const NON_PUBLIC_IPV6 = new net.BlockList();
[
    ['2001::', 32], ['2001:2::', 48], ['2001:10::', 28], ['2001:20::', 28],
    ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]
].forEach(([address, prefix]) => NON_PUBLIC_IPV6.addSubnet(address, prefix, 'ipv6'));

// 公開権威 DNS 向けの保守的なポリシー。汎用の通信 API には無条件で適用しない。
export function isPublicDnsServerAddress(address) {
    if (typeof address !== 'string') return false;
    switch (net.isIP(address)) {
        case 4:
            return !NON_PUBLIC_IPV4.check(address, 'ipv4');
        case 6:
            return !address.includes('%') &&
                GLOBAL_UNICAST_IPV6.check(address, 'ipv6') &&
                !NON_PUBLIC_IPV6.check(address, 'ipv6');
        default:
            return false;
    }
}

export function isIPv6(ip) {
    return typeof ip === 'string' && ip.includes(':');
}

function isIpLiteral(ip) {
    return typeof ip === 'string' && net.isIP(ip) !== 0;
}

export function normalizeDnsName(name) {
    return String(name || '').trim().toLowerCase().replace(/\.$/, '');
}

export function isSubdomainOrEqual(childCandidate, parentCandidate) {
    const c = normalizeDnsName(childCandidate);
    const p = normalizeDnsName(parentCandidate);
    if (!c || !p) return false;
    if (c === p) return true;
    return c.endsWith('.' + p);
}

export function hasParentChildRelationship(domainA, domainB) {
    return isSubdomainOrEqual(domainA, domainB) || isSubdomainOrEqual(domainB, domainA);
}

export function isInBailiwickGlue(record, nsNames, delegatedZone) {
    return (record.type === 'A' || record.type === 'AAAA') &&
        nsNames.some(nsName => normalizeDnsName(nsName) === normalizeDnsName(record.name)) &&
        isSubdomainOrEqual(record.name, delegatedZone);
}

export function classifyReferralAddressRecords(
    additionals,
    nsNames,
    delegatedZone,
    parentZone = normalizeDnsName(delegatedZone).split('.').slice(1).join('.')
) {
    const normalizedNsNames = new Set(nsNames.map(normalizeDnsName));
    const normalizedParentZone = normalizeDnsName(parentZone);
    const inDomainGlueRecords = [];
    const siblingGlueRecords = [];
    const unrelatedAddressRecords = [];
    for (const record of additionals) {
        if ((record.type !== 'A' && record.type !== 'AAAA') ||
            !normalizedNsNames.has(normalizeDnsName(record.name))) continue;
        if (isSubdomainOrEqual(record.name, delegatedZone)) {
            inDomainGlueRecords.push(record);
        } else if (!normalizedParentZone || isSubdomainOrEqual(record.name, normalizedParentZone)) {
            siblingGlueRecords.push(record);
        } else {
            unrelatedAddressRecords.push(record);
        }
    }
    return { inDomainGlueRecords, siblingGlueRecords, unrelatedAddressRecords };
}

export function getReferralAddressRecords(
    additionals,
    nsNames,
    delegatedZone,
    gluePolicy = 'strict',
    serverZone = delegatedZone
) {
    if (!['strict', 'in-domain-only', 'allow-sibling'].includes(gluePolicy)) {
        throw new Error(`未対応の gluePolicy です: ${gluePolicy}`);
    }
    const { inDomainGlueRecords, siblingGlueRecords, unrelatedAddressRecords } =
        classifyReferralAddressRecords(additionals, nsNames, delegatedZone, serverZone);
    let selectedRecords = inDomainGlueRecords;
    if (gluePolicy === 'strict' && serverZone === '.') {
        selectedRecords = [...inDomainGlueRecords, ...siblingGlueRecords, ...unrelatedAddressRecords];
    } else if (gluePolicy === 'allow-sibling') {
        selectedRecords = [...inDomainGlueRecords, ...siblingGlueRecords].filter(record =>
            !normalizeDnsName(serverZone) || isSubdomainOrEqual(record.name, serverZone));
    }
    const selected = new Set(selectedRecords);
    return additionals.filter(record => selected.has(record));
}

export function getReferralNameserverCandidates(
    nsRecords,
    additionals,
    delegatedZone,
    { gluePolicy = 'strict', serverZone = delegatedZone, addressTypes = ['A', 'AAAA'] } = {}
) {
    if (!Array.isArray(addressTypes) || addressTypes.some(type => !['A', 'AAAA'].includes(type))) {
        throw new TypeError('addressTypes must be an array containing only A or AAAA');
    }
    const records = nsRecords.filter(record => record.type === 'NS');
    const addressRecords = getReferralAddressRecords(
        additionals, records.map(record => record.data), delegatedZone, gluePolicy, serverZone
    ).filter(record => addressTypes.includes(record.type));
    const candidates = records.map(nsRecord => {
        const nsName = normalizeDnsName(nsRecord.data);
        return {
            nsRecord,
            nsName,
            addressRecords: addressRecords.filter(record => normalizeDnsName(record.name) === nsName)
        };
    });
    return { addressRecords, candidates };
}

export const DNS_CACHE_TTL = {
    success: 30000,
    transient: 2000,
    // 恒久障害と誤認しないよう、タイムアウトも短命にキャッシュする (Infinity は不可)
    timeout: 2000
};

// レコード TTL (秒) と上限 (ms) の小さい方をキャッシュ期間として採用する。
// 否定応答 (NXDOMAIN / NODATA) は RFC 2308 に従い、AUTHORITY の SOA の TTL と MINIMUM の小さい方も上限にする
function computeSuccessTtlMs(decoded, capMs = DNS_CACHE_TTL.success) {
    let minTtlSeconds = Infinity;
    for (const section of [decoded?.answers, decoded?.authorities]) {
        for (const record of section || []) {
            if (typeof record.ttl === 'number' && record.ttl >= 0) {
                minTtlSeconds = Math.min(minTtlSeconds, record.ttl);
            }
            const soaMinimum = section === decoded.authorities && record.type === 'SOA' ? record.data?.minimum : undefined;
            if (typeof soaMinimum === 'number' && soaMinimum >= 0) {
                minTtlSeconds = Math.min(minTtlSeconds, soaMinimum);
            }
        }
    }
    return minTtlSeconds === Infinity
        ? capMs
        : Math.min(minTtlSeconds * 1000, capMs);
}

// NOERROR に加えて NXDOMAIN もキャッシュする。SOA の無い NXDOMAIN は保持期間を決められないためキャッシュしない (RFC 2308)。
// SERVFAIL / REFUSED などはサーバー側の一時的な状態であり得るためキャッシュしない
function isCacheableResponse(decoded) {
    if (decoded.rcode === 'NOERROR') return true;
    return decoded.rcode === 'NXDOMAIN' && (decoded.authorities || []).some(record => record.type === 'SOA');
}

function buildDnsError(code, { domain, serverIp, qType, transport, detail, retryable }) {
    return {
        error: code,
        name: domain,
        serverIp,
        qType,
        transport,
        retryable,
        ...(detail !== undefined ? { detail } : {})
    };
}

function buildAbortError({ domain, serverIp, qType, transport, signal }) {
    return buildDnsError('ABORTED', {
        domain,
        serverIp,
        qType,
        transport,
        detail: signal?.reason?.message,
        retryable: false
    });
}

export function getCacheEntry(dnsResponseCache, cacheKey) {
    const entry = dnsResponseCache.get(cacheKey);
    if (!entry) {
        return null;
    }

    if (entry.expiresAt <= Date.now()) {
        dnsResponseCache.delete(cacheKey);
        return null;
    }

    return entry.value;
}

// 応答キャッシュの最大エントリ数。大量の名前を問い合わせさせる攻撃でメモリを使い切らないよう上限を設ける
export const DNS_RESPONSE_CACHE_MAX_ENTRIES = 10000;

// 上限を超える場合は最も古く挿入されたエントリから追い出す (Map の挿入順を利用)
function setBounded(map, key, entry, maxEntries) {
    if (map.has(key)) map.delete(key);
    while (map.size >= maxEntries) {
        const oldestKey = map.keys().next().value;
        if (oldestKey === undefined) break;
        map.delete(oldestKey);
    }
    map.set(key, entry);
}

// エントリ数の上限を指定した応答キャッシュ (Map) を作る。通常の Map を渡した場合は既定の上限を使う
export function createDnsResponseCache(maxEntries = DNS_RESPONSE_CACHE_MAX_ENTRIES) {
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) {
        throw new TypeError('maxEntries must be a positive safe integer');
    }
    const cache = new Map();
    cache.maxEntries = maxEntries;
    return cache;
}

function getCacheMaxEntries(dnsResponseCache) {
    const maxEntries = dnsResponseCache?.maxEntries;
    return Number.isSafeInteger(maxEntries) && maxEntries > 0 ? maxEntries : DNS_RESPONSE_CACHE_MAX_ENTRIES;
}

export function setCacheEntry(dnsResponseCache, cacheKey, value, ttlMs = DNS_CACHE_TTL.success) {
    setBounded(dnsResponseCache, cacheKey, {
        value,
        expiresAt: Date.now() + ttlMs
    }, getCacheMaxEntries(dnsResponseCache));
}

// 再試行・フォールバック先がキャッシュした結果を、経路情報を付けて元の問い合わせのキーに保存する。
// キャッシュから復元した結果でも、最初に取得したときの経路 (TCP フォールバックなど) が分かるようにするため
function shareCachedResult(dnsResponseCache, sourceKey, targetKey, annotations) {
    const entry = dnsResponseCache.get(sourceKey);
    if (!entry || entry.expiresAt <= Date.now()) return;
    setBounded(dnsResponseCache, targetKey, {
        value: { ...entry.value, ...annotations },
        expiresAt: entry.expiresAt
    }, getCacheMaxEntries(dnsResponseCache));
}

function normalizeQueryOptions(options, defaults = {}) {
    if (typeof options === 'boolean') {
        return { ...defaults, useEdns: options };
    }
    // 明示的に undefined を渡されたオプションで既定値を消さない (例: { udpTries: undefined })
    const provided = Object.fromEntries(Object.entries(options || {}).filter(([, value]) => value !== undefined));
    const normalized = { ...defaults, ...provided };
    if (normalized.queryBudget !== undefined &&
        (!normalized.queryBudget || !Number.isSafeInteger(normalized.queryBudget.remaining) ||
            normalized.queryBudget.remaining < 0)) {
        throw new TypeError('queryBudget.remaining must be a non-negative safe integer');
    }
    if (normalized.udpTries !== undefined && (!Number.isSafeInteger(normalized.udpTries) || normalized.udpTries < 1)) {
        throw new TypeError('udpTries must be a positive safe integer');
    }
    if (normalized.udpRetryIntervalMs !== undefined &&
        !(Number.isFinite(normalized.udpRetryIntervalMs) && normalized.udpRetryIntervalMs > 0)) {
        throw new TypeError('udpRetryIntervalMs must be a positive number');
    }
    return normalized;
}

export function createQueryBudget(maxQueries) {
    if (!Number.isSafeInteger(maxQueries) || maxQueries < 0) {
        throw new TypeError('maxQueries must be a non-negative safe integer');
    }
    return { remaining: maxQueries, exhausted: false };
}

function getQueryLimitError(domain, serverIp, qType, transport, options, consume = false) {
    const budget = options.queryBudget;
    if (!budget) return null;
    if (budget.remaining > 0) {
        if (consume) budget.remaining--;
        return null;
    }
    budget.exhausted = true;
    return buildDnsError('QUERY_LIMIT_EXCEEDED', {
        domain, serverIp, qType, transport, retryable: false,
        detail: 'The shared DNS transmission budget has been exhausted'
    });
}

function getDnsCacheKey(serverIp, qType, domain, options) {
    return `${serverIp}|${qType}|${domain}|udpPort:${options.udpPort}|tcpPort:${options.tcpPort}|edns:${options.useEdns ? 1 : 0}|do:${options.dnssecOk ? 1 : 0}|timeout:${options.timeoutMs}|policy:${getIdentity(options.isAllowedServerIP)}`;
}

function getBlockedAddressError(domain, serverIp, qType, transport, options) {
    if (options.isAllowedServerIP === undefined) return null;
    if (typeof options.isAllowedServerIP !== 'function') {
        throw new TypeError('isAllowedServerIP must be a function');
    }
    if (options.isAllowedServerIP(serverIp)) return null;
    return buildDnsError('BLOCKED_ADDRESS', {
        domain, serverIp, qType, transport, retryable: false,
        detail: `DNS server address ${serverIp} is rejected by isAllowedServerIP`
    });
}

function filterAllowedAddresses(ips, dependencies) {
    const options = {
        ...(dependencies.queryOptions || {}),
        ...(dependencies.isAllowedServerIP !== undefined ? { isAllowedServerIP: dependencies.isAllowedServerIP } : {})
    };
    return ips.filter(ip => !getBlockedAddressError('', ip, '', 'udp', options));
}

function getAdditionals(options) {
    if (!options.useEdns) return [];
    return [{
        type: 'OPT',
        name: '.',
        udpPayloadSize: options.udpPayloadSize,
        flags: options.dnssecOk ? dnsPacket.DNSSEC_OK : 0
    }];
}

// キャッシュポイズニング対策として、予測困難な暗号論的乱数で 16 bit の id を生成する
function createQueryId() {
    return randomInt(0, 65536);
}

function stripTrailingDot(name) {
    const value = String(name ?? '').trim();
    return value === '.' ? value : value.replace(/\.$/, '');
}

// DNS 0x20 (draft-vixie-dnsext-dns0x20): question 名の英字の大文字小文字をランダム化し、
// 応答側で完全一致を要求することで、偽装応答に必要な推測ビット数を増やす
function randomizeNameCase(name) {
    const chars = [...String(name)];
    const random = randomBytes(chars.length);
    return chars.map((ch, i) => {
        if (!/[a-z]/i.test(ch)) return ch;
        return (random[i] & 1) ? ch.toUpperCase() : ch.toLowerCase();
    }).join('');
}

// 0x20 で変化させた owner 名を呼び出し側が指定した表記に戻し、下流の比較処理に影響を与えないようにする
function restoreQueryNameCase(decoded, sentName, domain) {
    if (sentName === domain) return decoded;
    const lowerDomain = normalizeDnsName(domain);
    const restoredName = stripTrailingDot(domain);
    const restore = records => Array.isArray(records)
        ? records.map(record => (record && typeof record.name === 'string' &&
            normalizeDnsName(record.name) === lowerDomain)
            ? { ...record, name: restoredName }
            : record)
        : records;
    return {
        ...decoded,
        questions: restore(decoded.questions),
        answers: restore(decoded.answers),
        authorities: restore(decoded.authorities),
        additionals: restore(decoded.additionals)
    };
}

// 遅延して届いた別クエリの応答や偽装応答を拾わないよう、id と question を照合する。
// 戻り値: 'match' | 'case-mismatch' (0x20 の大文字小文字のみ不一致) | 'mismatch'
function classifyResponse(decoded, queryId, sentName, qType) {
    if (decoded.id !== queryId) return 'mismatch';
    if (decoded.type !== 'response') return 'mismatch';
    const questions = decoded.questions || [];
    // FORMERR では question セクションが省略される実装があるため、その場合のみ id 一致で許容する
    // (FORMERR はレコードを含まずキャッシュもされないため、偽装されてもキャッシュポイズニングには使えない)
    if (questions.length === 0) return decoded.rcode === 'FORMERR' ? 'match' : 'mismatch';
    if (questions.length !== 1) return 'mismatch';
    const question = questions[0];
    if (question.type !== qType || normalizeDnsName(question.name) !== normalizeDnsName(sentName)) {
        return 'mismatch';
    }
    return stripTrailingDot(question.name) === stripTrailingDot(sentName) ? 'match' : 'case-mismatch';
}

function isMatchingResponse(decoded, queryId, domain, qType) {
    return classifyResponse(decoded, queryId, domain, qType) !== 'mismatch';
}

const DNS_HEADER_LENGTH = 12;
const DNS_QR_BIT = 0x80;
const DNS_PORT = 53;
// TCP で 1 接続から受信するデータ量の上限 (最大メッセージ長 65535 + 長さ 2 バイトの数倍)
const MAX_TCP_RECEIVE_BYTES = 4 * (65535 + 2);
// ソースポートのランダム化範囲 (特権ポートは避ける)
const SOURCE_PORT_MIN = 1024;
const SOURCE_PORT_MAX_EXCLUSIVE = 65536;
const MAX_SOURCE_PORT_ATTEMPTS = 8;

function isValidDnsPort(port) {
    return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function bindSocket(socket, port) {
    return new Promise((resolve, reject) => {
        const onError = (err) => reject(err);
        socket.once('error', onError);
        socket.bind({ port, exclusive: true }, () => {
            socket.removeListener('error', onError);
            resolve(socket);
        });
    });
}

// OS のエフェメラルポート範囲 (環境によっては 12 bit 程度) に依存せず、
// 暗号論的乱数で選んだソースポートにバインドして偽装応答に必要な推測空間を広げる
async function createRandomPortSocket(socketType, onCreate = () => {}) {
    for (let attempt = 0; attempt < MAX_SOURCE_PORT_ATTEMPTS; attempt++) {
        const socket = dgram.createSocket(socketType);
        onCreate(socket);
        try {
            return await bindSocket(socket, randomInt(SOURCE_PORT_MIN, SOURCE_PORT_MAX_EXCLUSIVE));
        } catch (err) {
            try { socket.close(); } catch (e) {}
            if (err?.code !== 'EADDRINUSE' && err?.code !== 'EACCES') throw err;
        }
    }
    const socket = dgram.createSocket(socketType);
    onCreate(socket);
    try {
        return await bindSocket(socket, 0);
    } catch (err) {
        try { socket.close(); } catch (e) {}
        throw err;
    }
}

function buildInvalidServerError(domain, serverIp, qType, transport) {
    return buildDnsError('SEND_ERROR', {
        domain,
        serverIp,
        qType,
        transport,
        detail: 'serverIp must be an IPv4/IPv6 address literal',
        retryable: false
    });
}

function buildInvalidPortError(domain, serverIp, qType, transport, portName) {
    return buildDnsError('SEND_ERROR', {
        domain,
        serverIp,
        qType,
        transport,
        detail: `${portName} must be an integer between 1 and 65535`,
        retryable: false
    });
}

export function queryDirectlyTCP(domain, serverIp, dnsResponseCache, qType = 'NS', queryOptions = {}) {
    const options = normalizeQueryOptions(queryOptions, {
        useEdns: true,
        dnssecOk: false,
        udpPayloadSize: 1232,
        udpPort: DNS_PORT,
        tcpPort: DNS_PORT,
        timeoutMs: 5000
    });

    return new Promise((resolve) => {
        if (options.signal?.aborted) {
            return resolve(buildAbortError({ domain, serverIp, qType, transport: 'tcp', signal: options.signal }));
        }
        if (!isIpLiteral(serverIp)) {
            return resolve(buildInvalidServerError(domain, serverIp, qType, 'tcp'));
        }
        const blocked = getBlockedAddressError(domain, serverIp, qType, 'tcp', options);
        if (blocked) return resolve(blocked);
        if (!isValidDnsPort(options.tcpPort)) {
            return resolve(buildInvalidPortError(domain, serverIp, qType, 'tcp', 'tcpPort'));
        }
        if (!isValidDnsPort(options.udpPort)) {
            return resolve(buildInvalidPortError(domain, serverIp, qType, 'tcp', 'udpPort'));
        }

        const cacheKey = getDnsCacheKey(serverIp, qType, domain, options);
        const cachedResult = getCacheEntry(dnsResponseCache, cacheKey);
        // 以前に同じサーバー・タイプ・ドメインに対して問い合わせ済みなら、即時復元
        if (cachedResult) {
            return resolve({ ...cachedResult, isCached: true });
        }
        const queryLimit = getQueryLimitError(domain, serverIp, qType, 'tcp', options);
        if (queryLimit) return resolve(queryLimit);

        let settled = false;
        let socket = null;
        let timer = null;
        let abortHandler = null;

        const finish = (result) => {
            if (settled) return;
            settled = true;
            if (timer) clearTimeout(timer);
            if (abortHandler) options.signal.removeEventListener('abort', abortHandler);
            if (socket) socket.destroy();
            resolve(result);
        };

        if (options.signal) {
            abortHandler = () => finish(buildAbortError({
                domain,
                serverIp,
                qType,
                transport: 'tcp',
                signal: options.signal
            }));
            options.signal.addEventListener('abort', abortHandler, { once: true });
        }

        const queryId = createQueryId();

        try {
            const tcpBuf = dnsPacket.streamEncode({
                type: 'query',
                id: queryId,
                questions: [{ type: qType, name: domain }],
                additionals: getAdditionals(options)
            });

            socket = net.createConnection({ host: serverIp, port: options.tcpPort }, () => {
                if (settled) return;
                const queryLimit = getQueryLimitError(domain, serverIp, qType, 'tcp', options, true);
                if (queryLimit) return finish(queryLimit);
                socket.write(tcpBuf);
            });

            timer = setTimeout(() => {
                const timeoutResult = buildDnsError('TIMEOUT', { domain, serverIp, qType, transport: 'tcp', retryable: true });
                setCacheEntry(dnsResponseCache, cacheKey, timeoutResult, DNS_CACHE_TTL.timeout);
                finish(timeoutResult);
            }, options.timeoutMs);

            socket.on('error', (err) => {
                const socketError = buildDnsError('SOCKET_ERROR', { domain, serverIp, qType, transport: 'tcp', detail: err.message, retryable: true });
                setCacheEntry(dnsResponseCache, cacheKey, socketError, DNS_CACHE_TTL.transient);
                finish(socketError);
            });

            // 応答を返さずに切断された場合は、タイムアウトまで待たずに失敗を確定させる
            socket.on('close', () => {
                if (settled) return;
                const closedError = buildDnsError('SOCKET_ERROR', { domain, serverIp, qType, transport: 'tcp', detail: 'Connection closed before a complete response was received', retryable: true });
                setCacheEntry(dnsResponseCache, cacheKey, closedError, DNS_CACHE_TTL.transient);
                finish(closedError);
            });

            let receivedData = Buffer.alloc(0);
            let totalReceivedBytes = 0;
            socket.on('data', (chunk) => {
                if (settled) return;
                totalReceivedBytes += chunk.length;
                if (totalReceivedBytes > MAX_TCP_RECEIVE_BYTES) {
                    const overflowError = buildDnsError('DECODE_ERROR', { domain, serverIp, qType, transport: 'tcp', detail: 'TCP response exceeded the size limit', retryable: false });
                    setCacheEntry(dnsResponseCache, cacheKey, overflowError, DNS_CACHE_TTL.transient);
                    return finish(overflowError);
                }
                receivedData = Buffer.concat([receivedData, chunk]);

                while (receivedData.length >= 2) {
                    // 先頭 2バイトから DNSメッセージの長さを取得
                    const msgLength = receivedData.readUInt16BE(0);
                    if (receivedData.length < msgLength + 2) break;

                    // デコード前にヘッダの id と QR ビットを確認し、無関係なメッセージは解析せず破棄する
                    if (msgLength < DNS_HEADER_LENGTH ||
                        receivedData.readUInt16BE(2) !== queryId ||
                        (receivedData[4] & DNS_QR_BIT) === 0) {
                        receivedData = receivedData.subarray(2 + msgLength);
                        continue;
                    }

                    try {
                        const decoded = dnsPacket.streamDecode(receivedData);
                        if (!decoded) break;

                        receivedData = receivedData.subarray(2 + msgLength);

                        // 遅延・不正な応答を受理しないよう、id と質問内容を照合する
                        if (!isMatchingResponse(decoded, queryId, domain, qType)) {
                            continue; // このメッセージは破棄し、後続データを引き続き待つ
                        }

                        const tcpSuccess = { ...decoded, transport: 'tcp' };
                        if (isCacheableResponse(decoded)) {
                            setCacheEntry(dnsResponseCache, cacheKey, tcpSuccess, computeSuccessTtlMs(decoded));
                        }
                        return finish(tcpSuccess);
                    } catch (e) {
                        const decodeError = buildDnsError('DECODE_ERROR', { domain, serverIp, qType, transport: 'tcp', detail: e.message, retryable: false });
                        setCacheEntry(dnsResponseCache, cacheKey, decodeError, DNS_CACHE_TTL.transient);
                        return finish(decodeError);
                    }
                }
            });
        } catch (e) {
            const sendError = buildDnsError('SEND_ERROR', { domain, serverIp, qType, transport: 'tcp', detail: e.message, retryable: true });
            setCacheEntry(dnsResponseCache, cacheKey, sendError, DNS_CACHE_TTL.transient);
            finish(sendError);
        }
    });
}

const UDP_QUERY_DEFAULTS = Object.freeze({
    useEdns: true,
    dnssecOk: false,
    udpPayloadSize: 1232,
    udpPort: DNS_PORT,
    tcpPort: DNS_PORT,
    timeoutMs: 5000,
    use0x20: true,
    // dig の +tries=3 と同じ送信回数。再送までの待ち時間は 1 秒から倍々に伸ばし (1 秒 → 2 秒)、
    // 全体は timeoutMs に収める (既定では 0 秒・1 秒後・3 秒後に送信し、5 秒で打ち切る)
    udpTries: 3,
    udpRetryIntervalMs: 1000
});

// 応答待ちの同一 UDP 問い合わせ (サーバー・名前・タイプ・オプションが同じもの) の合流用。
// 同じ問い合わせを並行して複数送ると、偽装応答がいずれかに一致する確率が送信数に比例して上がる
// (誕生日攻撃, CERT VU#457875)。応答待ちの間は 1 本にまとめ、結果を全呼び出し元で共有する。
const inFlightUdpQueries = new Map();

function getUdpInFlightKey(cacheKey, options) {
    return `${cacheKey}|udp:${options.udpPayloadSize}|0x20:${options.use0x20 ? 1 : 0}|tries:${options.udpTries},${options.udpRetryIntervalMs}|budget:${getIdentity(options.queryBudget)}`;
}

export function queryDirectlyUDP(domain, serverIp, dnsResponseCache, qType = 'NS', queryOptions = true) {
    const options = normalizeQueryOptions(queryOptions, UDP_QUERY_DEFAULTS);
    const callerSignal = options.signal;

    if (callerSignal?.aborted) {
        return Promise.resolve(buildAbortError({ domain, serverIp, qType, transport: 'udp', signal: callerSignal }));
    }
    if (!isIpLiteral(serverIp)) {
        return Promise.resolve(buildInvalidServerError(domain, serverIp, qType, 'udp'));
    }
    const blocked = getBlockedAddressError(domain, serverIp, qType, 'udp', options);
    if (blocked) return Promise.resolve(blocked);
    if (!isValidDnsPort(options.udpPort)) {
        return Promise.resolve(buildInvalidPortError(domain, serverIp, qType, 'udp', 'udpPort'));
    }
    if (!isValidDnsPort(options.tcpPort)) {
        return Promise.resolve(buildInvalidPortError(domain, serverIp, qType, 'udp', 'tcpPort'));
    }

    const cacheKey = getDnsCacheKey(serverIp, qType, domain, options);
    const cachedResult = getCacheEntry(dnsResponseCache, cacheKey);
    if (cachedResult) {
        return Promise.resolve({ ...cachedResult, isCached: true });
    }

    const inFlightKey = getUdpInFlightKey(cacheKey, options);
    let flight = inFlightUdpQueries.get(inFlightKey);
    if (!flight) {
        // 実際の問い合わせは呼び出し元の signal ではなく共有用の signal で制御し、
        // 待っている呼び出し元が全員中断した場合にだけ中断する
        const controller = new AbortController();
        flight = { controller, cache: dnsResponseCache, subscribers: 0, settled: false };
        flight.promise = performUdpQuery(domain, serverIp, dnsResponseCache, qType, {
            ...options,
            signal: controller.signal
        }).catch(err => buildDnsError('SOCKET_ERROR', {
            domain, serverIp, qType, transport: 'udp', detail: err?.message, retryable: true
        })).then((result) => {
            flight.settled = true;
            if (inFlightUdpQueries.get(inFlightKey) === flight) inFlightUdpQueries.delete(inFlightKey);
            return result;
        });
        inFlightUdpQueries.set(inFlightKey, flight);
    }

    flight.subscribers++;
    return new Promise((resolve) => {
        let done = false;
        let abortHandler = null;

        const leave = () => {
            done = true;
            flight.subscribers--;
            if (abortHandler) callerSignal.removeEventListener('abort', abortHandler);
        };

        if (callerSignal) {
            abortHandler = () => {
                if (done) return;
                leave();
                if (flight.subscribers === 0 && !flight.settled) {
                    if (inFlightUdpQueries.get(inFlightKey) === flight) inFlightUdpQueries.delete(inFlightKey);
                    flight.controller.abort(callerSignal.reason);
                }
                resolve(buildAbortError({ domain, serverIp, qType, transport: 'udp', signal: callerSignal }));
            };
            callerSignal.addEventListener('abort', abortHandler, { once: true });
        }

        flight.promise.then((result) => {
            if (done) return;
            leave();
            // 合流した呼び出し元が別のキャッシュを使っている場合も、問い合わせ結果のキャッシュを反映する
            if (dnsResponseCache && dnsResponseCache !== flight.cache) {
                const entry = flight.cache?.get?.(cacheKey);
                if (entry) setBounded(dnsResponseCache, cacheKey, { ...entry }, getCacheMaxEntries(dnsResponseCache));
            }
            resolve({ ...result });
        });
    });
}

// 中断・宛先・ポート・キャッシュの確認は、唯一の呼び出し元である queryDirectlyUDP が同期的に済ませている
function performUdpQuery(domain, serverIp, dnsResponseCache, qType, options) {
    return new Promise((resolve) => {
        const cacheKey = getDnsCacheKey(serverIp, qType, domain, options);
        const queryLimit = getQueryLimitError(domain, serverIp, qType, 'udp', options);
        if (queryLimit) return resolve(queryLimit);

        const socketType = isIPv6(serverIp) ? 'udp6' : 'udp4';
        let client = null;
        let settled = false;
        let timer = null;
        let abortHandler = null;
        let caseMismatchSeen = false;
        let lastDecodeError = null;
        let retransmitTimer = null;
        let attempts = 0;
        const startedAt = Date.now();
        // 再送した場合だけ、結果に送信回数を付ける
        const attemptInfo = () => (attempts > 1 ? { udpAttempts: attempts } : {});
        // 送信予算が尽きて再送できなかった場合の失敗は、予算に依存する結果なのでキャッシュしない
        let retryBudgetExhausted = false;

        const closeClient = () => {
            if (retransmitTimer) clearTimeout(retransmitTimer);
            retransmitTimer = null;
            if (!client) return;
            try { client.close(); } catch (e) {}
            client = null;
        };

        const finish = (result) => {
            if (settled) return;
            settled = true;
            if (timer) clearTimeout(timer);
            if (abortHandler) options.signal.removeEventListener('abort', abortHandler);
            closeClient();
            resolve(result);
        };

        // 再試行・フォールバックの結果で完了させる (現在のソケットは閉じて以降の受信を止める)
        const handOff = (promise) => {
            if (settled) return;
            if (timer) clearTimeout(timer);
            timer = null;
            closeClient();
            promise.then(finish);
        };

        if (options.signal) {
            abortHandler = () => finish(buildAbortError({
                domain,
                serverIp,
                qType,
                transport: 'udp',
                signal: options.signal
            }));
            options.signal.addEventListener('abort', abortHandler, { once: true });
        }

        const queryId = createQueryId();
        const sentName = options.use0x20 ? randomizeNameCase(domain) : domain;

        let buf;
        try {
            buf = dnsPacket.encode({
                type: 'query',
                id: queryId,
                questions: [{ type: qType, name: sentName }],
                additionals: getAdditionals(options)
            });
        } catch (e) {
            const sendError = buildDnsError('SEND_ERROR', { domain, serverIp, qType, transport: 'udp', detail: e.message, retryable: false });
            setCacheEntry(dnsResponseCache, cacheKey, sendError, DNS_CACHE_TTL.transient);
            return finish(sendError);
        }

        timer = setTimeout(() => {
            timer = null;
            // 大文字小文字を保持しないサーバーへの互換措置として、id・質問内容が一致し
            // 大文字小文字のみ異なる応答を受信していた場合に限り 0x20 なしで再試行する
            if (caseMismatchSeen && options.use0x20) {
                return handOff(queryDirectlyUDP(domain, serverIp, dnsResponseCache, qType, {
                    ...options,
                    use0x20: false
                }).then((result) => {
                    const annotations = { caseRandomizationFallback: true };
                    shareCachedResult(dnsResponseCache, cacheKey, cacheKey, annotations);
                    return { ...result, ...annotations };
                }));
            }
            if (lastDecodeError !== null) {
                const decodeError = {
                    ...buildDnsError('DECODE_ERROR', { domain, serverIp, qType, transport: 'udp', detail: lastDecodeError, retryable: false }),
                    ...(retryBudgetExhausted ? { retryBudgetExhausted } : {})
                };
                if (!retryBudgetExhausted) setCacheEntry(dnsResponseCache, cacheKey, decodeError, DNS_CACHE_TTL.transient);
                return finish(decodeError);
            }
            const timeoutResult = {
                ...buildDnsError('TIMEOUT', { domain, serverIp, qType, transport: 'udp', retryable: true }),
                ...attemptInfo(),
                ...(retryBudgetExhausted ? { retryBudgetExhausted } : {})
            };
            if (!retryBudgetExhausted) setCacheEntry(dnsResponseCache, cacheKey, timeoutResult, DNS_CACHE_TTL.timeout);
            return finish(timeoutResult);
        }, options.timeoutMs);

        const onMessage = (msg, rinfo) => {
            if (settled) return;
            // 想定外の送信元アドレス・ポートからの応答 (スプーフィング等) は無視し、正規の応答を待ち続ける
            if (rinfo && (String(rinfo.address).toLowerCase() !== serverIp.toLowerCase() ||
                (rinfo.port !== undefined && rinfo.port !== options.udpPort))) {
                return;
            }
            // デコード前にヘッダの id と QR ビットを確認する。不一致のデータグラムは解析もせず破棄し、
            // 偽装された不正パケット 1 つで問い合わせが打ち切られないようにする
            if (!Buffer.isBuffer(msg) || msg.length < DNS_HEADER_LENGTH ||
                msg.readUInt16BE(0) !== queryId || (msg[2] & DNS_QR_BIT) === 0) {
                return;
            }

            let decoded;
            try {
                decoded = dnsPacket.decode(msg);
            } catch (e) {
                // id が一致していても偽装の可能性があるため、確定エラーにはせず正規の応答を待ち続ける
                lastDecodeError = e.message;
                return;
            }

            try {
                const verdict = classifyResponse(decoded, queryId, sentName, qType);
                // 0x20 を使っていない場合は従来どおり大文字小文字を区別しない
                if (verdict === 'case-mismatch' && options.use0x20) {
                    caseMismatchSeen = true;
                    return;
                }
                if (verdict === 'mismatch') return;

                decoded = restoreQueryNameCase(decoded, sentName, domain);

                if (decoded.rcode === 'FORMERR' && options.useEdns) {
                    const retryOptions = { ...options, useEdns: false, dnssecOk: false };
                    return handOff(queryDirectlyUDP(domain, serverIp, dnsResponseCache, qType, retryOptions)
                        .then((result) => {
                            const annotations = { retryWithoutEdns: true };
                            shareCachedResult(dnsResponseCache,
                                getDnsCacheKey(serverIp, qType, domain, retryOptions), cacheKey, annotations);
                            return { ...result, ...annotations };
                        }));
                }

                const isTruncated = (decoded.flags & dnsPacket.TRUNCATED_RESPONSE) !== 0;
                if (isTruncated) {
                    return handOff(queryDirectlyTCP(domain, serverIp, dnsResponseCache, qType, options)
                        .then(
                            (tcpResult) => {
                                // TCP へ切り替える前に UDP を再送していた場合は、その送信回数も残す
                                const annotations = { retryFrom: 'udp-truncated', isFallback: true, ...attemptInfo() };
                                shareCachedResult(dnsResponseCache, cacheKey, cacheKey, annotations);
                                return { ...tcpResult, transport: tcpResult?.transport || 'tcp', ...annotations };
                            },
                            err => ({
                                error: 'TCP_FALLBACK_ERROR',
                                detail: err?.message || 'TCP fallback failed',
                                transport: 'tcp',
                                retryFrom: 'udp-truncated',
                                isFallback: true
                            })
                        ));
                }

                const udpSuccess = { ...decoded, transport: 'udp', ...attemptInfo() };
                if (isCacheableResponse(decoded)) {
                    setCacheEntry(dnsResponseCache, cacheKey, udpSuccess, computeSuccessTtlMs(decoded));
                }

                return finish(udpSuccess);
            } catch (e) {
                const decodeError = buildDnsError('DECODE_ERROR', { domain, serverIp, qType, transport: 'udp', detail: e.message, retryable: false });
                setCacheEntry(dnsResponseCache, cacheKey, decodeError, DNS_CACHE_TTL.transient);
                return finish(decodeError);
            }
        };

        // パケットロスを無応答と誤認しないよう、応答がなければ同じソケットから同じ問い合わせを再送する。
        // id・ソースポートは変えないため、遅れて届いた先行分への応答もそのまま受理できる
        const scheduleRetransmit = () => {
            if (attempts >= options.udpTries) return;
            const delayMs = options.udpRetryIntervalMs * 2 ** (attempts - 1);
            if (Date.now() - startedAt + delayMs >= options.timeoutMs) return;
            retransmitTimer = setTimeout(() => {
                retransmitTimer = null;
                if (settled || !client) return;
                // イベントループの停滞で期限を過ぎてから実行された場合は送信しない
                if (Date.now() - startedAt >= options.timeoutMs) return;
                // 送信予算が尽きた場合は再送せず、送信済みの問い合わせへの応答を待ち続ける
                if (getQueryLimitError(domain, serverIp, qType, 'udp', options, true)) {
                    retryBudgetExhausted = true;
                    return;
                }
                sendQuery();
            }, delayMs);
        };

        const sendQuery = () => {
            const isFirstAttempt = attempts === 0;
            attempts++;
            client.send(buf, 0, buf.length, options.udpPort, serverIp, (err) => {
                // 再送の送信失敗では打ち切らず、送信済みの問い合わせへの応答を待つ
                if (err && isFirstAttempt) {
                    const sendError = buildDnsError('SEND_ERROR', { domain, serverIp, qType, transport: 'udp', detail: err.message, retryable: true });
                    setCacheEntry(dnsResponseCache, cacheKey, sendError, DNS_CACHE_TTL.transient);
                    return finish(sendError);
                }
            });
            scheduleRetransmit();
        };

        // バインド中のソケットも中断時に即座に閉じられるよう client に保持する
        createRandomPortSocket(socketType, (socket) => {
            if (settled) {
                try { socket.close(); } catch (e) {}
                return;
            }
            client = socket;
        })
            .then((socket) => {
                if (settled) {
                    try { socket.close(); } catch (e) {}
                    return;
                }
                client = socket;

                client.on('error', (err) => {
                    const socketError = buildDnsError('SOCKET_ERROR', { domain, serverIp, qType, transport: 'udp', detail: err.message, retryable: true });
                    setCacheEntry(dnsResponseCache, cacheKey, socketError, DNS_CACHE_TTL.transient);
                    return finish(socketError);
                });
                client.on('message', onMessage);

                const queryLimit = getQueryLimitError(domain, serverIp, qType, 'udp', options, true);
                if (queryLimit) return finish(queryLimit);
                sendQuery();
            })
            .catch((err) => {
                const socketError = buildDnsError('SOCKET_ERROR', { domain, serverIp, qType, transport: 'udp', detail: err?.message, retryable: true });
                setCacheEntry(dnsResponseCache, cacheKey, socketError, DNS_CACHE_TTL.transient);
                return finish(socketError);
            });
    });
}

// ルートヒント (https://www.internic.net/domain/named.root)。ここだけは OS/フルサービスリゾルバに頼らずに
// 自己解決を開始するための起点として固定で持つ。
export const ROOT_SERVERS = Object.freeze([
    ['a', '198.41.0.4', '2001:503:ba3e::2:30'],
    ['b', '170.247.170.2', '2801:1b8:10::b'],
    ['c', '192.33.4.12', '2001:500:2::c'],
    ['d', '199.7.91.13', '2001:500:2d::d'],
    ['e', '192.203.230.10', '2001:500:a8::e'],
    ['f', '192.5.5.241', '2001:500:2f::f'],
    ['g', '192.112.36.4', '2001:500:12::d0d'],
    ['h', '198.97.190.53', '2001:500:1::53'],
    ['i', '192.36.148.17', '2001:7fe::53'],
    ['j', '192.58.128.30', '2001:503:c27::2:30'],
    ['k', '193.0.14.129', '2001:7fd::1'],
    ['l', '199.7.83.42', '2001:500:9f::42'],
    ['m', '202.12.27.33', '2001:dc3::35']
].map(([letter, ipv4, ipv6]) => Object.freeze({ name: `${letter}.root-servers.net`, ipv4, ipv6 })));
export const ROOT_SERVER_IPS = ROOT_SERVERS.map(server => server.ipv4);
export const ROOT_SERVER_IPV6_ADDRESSES = ROOT_SERVERS.map(server => server.ipv6);
// a.root-servers.net の IPv4 アドレス。呼び出し側が固定の起点を必要とする場合に使う。
export const ROOT_SERVER_BOOTSTRAP_IP = ROOT_SERVERS[0].ipv4;
// 応答しなかったルートサーバーを後回しにする期間
export const ROOT_SERVER_FAILURE_BACKOFF_MS = 60000;

const ROOT_SERVER_ADDRESSES = new Set([...ROOT_SERVER_IPS, ...ROOT_SERVER_IPV6_ADDRESSES]);
const rootServerFailures = new Map(); // ルートサーバーのアドレス -> 後回しにする期限

function hasGlobalIPv6Address() {
    try {
        return Object.values(os.networkInterfaces()).flat().some(entry =>
            entry && !entry.internal && (entry.family === 'IPv6' || entry.family === 6) &&
            GLOBAL_UNICAST_IPV6.check(String(entry.address).split('%')[0], 'ipv6'));
    } catch {
        return false;
    }
}

function shuffle(items) {
    const shuffled = [...items];
    for (let i = shuffled.length - 1; i > 0; i--) {
        const j = randomInt(0, i + 1);
        [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
    }
    return shuffled;
}

function validateRootServers(rootServers) {
    // every() は疎配列の空スロットを飛ばすため、密な配列に直してから検証する
    const list = Array.isArray(rootServers) ? Array.from(rootServers) : [];
    if (list.length === 0 || !list.every(isIpLiteral)) {
        throw new TypeError('rootServers must be a non-empty array of IPv4/IPv6 address literals');
    }
    return list;
}

let defaultRootServers = null;

// 組み込みのルートヒントの代わりに使うアドレス一覧をプロセス全体に設定する (独自ルートやテスト用)。
// 指定した順序のまま試す。null を渡すと組み込みのルートヒントに戻す。
export function setDefaultRootServers(rootServers) {
    defaultRootServers = rootServers === null ? null : validateRootServers(rootServers);
}

function getRootServerOverride(dependencies) {
    const rootServers = dependencies?.rootServers;
    return rootServers === undefined ? defaultRootServers : validateRootServers(rootServers);
}

// 一般的なフルサービスリゾルバと同様に、特定のルートサーバーへ問い合わせを集中させない。
// IPv4 / IPv6 の全ルートヒントから無作為な順に試し (IPv6 はホストがグローバル IPv6 アドレスを持つ場合のみ)、
// 直近に応答しなかったサーバーは後回しにする。
// dependencies.rootServers または setDefaultRootServers の指定時は、その順序のまま使う。
function getRootServerCandidates(dependencies) {
    const override = getRootServerOverride(dependencies);
    if (override) return override.map(ip => ({ ip, zone: '.' }));
    const now = Date.now();
    const isBackedOff = ip => rootServerFailures.get(ip) > now;
    const ips = shuffle([...ROOT_SERVER_IPS, ...(hasGlobalIPv6Address() ? ROOT_SERVER_IPV6_ADDRESSES : [])]);
    return [...ips.filter(ip => !isBackedOff(ip)), ...ips.filter(isBackedOff)]
        .map(ip => ({ ip, zone: '.' }));
}

function recordRootServerResult(ip, failed) {
    if (!ROOT_SERVER_ADDRESSES.has(ip)) return;
    if (failed) rootServerFailures.set(ip, Date.now() + ROOT_SERVER_FAILURE_BACKOFF_MS);
    else rootServerFailures.delete(ip);
}

export const NAMESERVER_IP_CACHE_TTL = 300000; // NS アドレスキャッシュの上限 (レコードに TTL が無い場合のフォールバック)
// 自己解決に失敗した NS 名の短時間ネガティブキャッシュ (同じ失敗する名前への再問い合わせ増幅を防ぐ)
export const NAMESERVER_NEGATIVE_CACHE_TTL = 5000;
export const NAMESERVER_CACHE_MAX_ENTRIES = 10000;

// NXNS 攻撃 (CVE-2020-12667 等) 型の増幅やリソース枯渇を防ぐための既定上限
export const RESOLUTION_LIMITS = Object.freeze({
    // 1 回のトップレベル解決 (入れ子の NS 名解決を含む) の問い合わせ関数呼び出し数の上限
    maxQueriesPerResolution: 100,
    // 1 つの referral から glue なしで自己解決を試みる NS 名の上限
    maxGluelessNsPerReferral: 5,
    // 1 つの referral から試行するアドレス付き候補の上限
    maxCandidatesPerReferral: 20,
    // glue なし NS 名の入れ子解決の深さ上限
    maxNsResolutionDepth: 5,
    // 1 つの名前についてルートから辿る referral の段数上限
    maxReferralDepth: 16,
    // 1 回の解決で追跡する CNAME の段数上限
    maxCnameChain: 8
});

// スコープ・正規化ホスト名・gluePolicy・アドレス種別 (A / AAAA) -> { ips, failed, expiresAt }
// 種別ごとに保持し、片方しか解決していない結果を完全な一覧として返さないようにする (ips は空配列もあり得る)。
// 解決に失敗した名前の短時間の記録 (failed: true) も同じキャッシュに持つ
const nameserverIpCache = new Map();
const ADDRESS_FAMILIES = ['A', 'AAAA'];
// 同一ホスト名・ポリシー・アドレス種別 (A / AAAA / ANY) の並行解決合流用 (Singleflight)
const inFlightNameserverResolutions = new Map();
const resolutionDiagnostics = Symbol('resolutionDiagnostics');

// 結果に影響する呼び出し側固有の差し替え (knownAddresses やクエリ関数) ごとにキャッシュを分離し、
// ある呼び出し元が持ち込んだアドレスが別の呼び出し元の解決結果を汚染しないようにする
const cacheScopeIds = new WeakMap();
let nextCacheScopeId = 1;

function getIdentity(value) {
    if (!value || (typeof value !== 'object' && typeof value !== 'function')) return '-';
    if (!cacheScopeIds.has(value)) cacheScopeIds.set(value, nextCacheScopeId++);
    return String(cacheScopeIds.get(value));
}

function getCacheScope(dependencies) {
    if (typeof dependencies === 'string') return dependencies;
    if (!dependencies) return `default|udp:${DNS_PORT},tcp:${DNS_PORT}`;
    const queryOptions = dependencies.queryOptions || {};
    const rootServers = getRootServerOverride(dependencies);
    const portScope = `udp:${queryOptions.udpPort ?? DNS_PORT},tcp:${queryOptions.tcpPort ?? DNS_PORT}` +
        (rootServers ? `|roots:${rootServers.join(',')}` : '');
    const { cacheScope } = dependencies;
    if (cacheScope !== undefined && (typeof cacheScope !== 'string' || cacheScope === '')) {
        throw new TypeError('cacheScope must be a non-empty string');
    }
    // 問い合わせ・解決関数を差し替える場合、既定では関数の同一性でキャッシュを分ける。
    // 呼び出しごとに作り直すラッパー関数でもキャッシュを共有できるよう、cacheScope で明示的に名前を付けられる
    const transportScope = cacheScope !== undefined
        ? [`named:${encodeURIComponent(cacheScope)}`]
        : [
            dependencies.queryDirectlyUDP,
            dependencies.resolveHostnameIPv4Self,
            dependencies.resolveHostnameIPv6Self
        ].map(getIdentity);
    const parts = [
        getIdentity(dependencies.knownAddresses),
        ...transportScope,
        getIdentity(dependencies.isAllowedServerIP || queryOptions.isAllowedServerIP)
    ];
    return `${parts.every(part => part === '-') ? 'default' : `scope:${parts.join(',')}`}|${portScope}`;
}

function getNameserverResolutionKey(hostname, gluePolicy = 'strict', scope = 'default') {
    return `${scope}|${normalizeDnsName(hostname)}|glue:${gluePolicy}`;
}

function getResolutionLimits(dependencies = {}) {
    const overrides = dependencies.resolutionLimits || {};
    const limits = { ...RESOLUTION_LIMITS };
    for (const key of Object.keys(RESOLUTION_LIMITS)) {
        const value = overrides[key];
        if (Number.isInteger(value) && value > 0) limits[key] = value;
    }
    return limits;
}

// 入れ子の解決全体で共有する問い合わせ予算
function getResolutionBudget(dependencies = {}) {
    if (dependencies.resolutionBudget) return dependencies.resolutionBudget;
    return {
        remaining: getResolutionLimits(dependencies).maxQueriesPerResolution,
        // 予算超過・深さ上限・循環検出など経路依存の打ち切りが起きた回数 (ネガティブキャッシュ可否の判定に使う)
        limitHits: 0
    };
}

function consumeResolutionBudget(budget) {
    if (budget.remaining <= 0) {
        budget.limitHits++;
        return false;
    }
    budget.remaining--;
    return true;
}

function markLimitHit(dependencies) {
    if (dependencies?.resolutionBudget) dependencies.resolutionBudget.limitHits++;
}

function getUnexpiredEntry(map, key) {
    const entry = map.get(key);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
        map.delete(key);
        return null;
    }
    return entry;
}

function getNameserverFamilyKey(hostname, gluePolicy, scope, family) {
    return `${getNameserverResolutionKey(hostname, gluePolicy, scope)}|${family}`;
}

function getFamilyCacheEntry(hostname, gluePolicy, scope, family) {
    return getUnexpiredEntry(nameserverIpCache, getNameserverFamilyKey(hostname, gluePolicy, scope, family));
}

// 指定した種別がすべて (権威応答で確定した結果として) キャッシュ済みの場合だけ、それらを合わせたアドレス一覧を返す。
// 解決失敗の記録 (failed) は確定した結果ではないため、ここでは未キャッシュとして扱う
function getCachedFamilyIPs(hostname, gluePolicy, scope, families) {
    const ips = [];
    for (const family of families) {
        const entry = getFamilyCacheEntry(hostname, gluePolicy, scope, family);
        if (!entry || entry.failed) return null;
        ips.push(...entry.ips);
    }
    return ips;
}

function cacheFamilyIPs(hostname, family, ips, ttlMs, gluePolicy, scope, failed = false) {
    if (!(ttlMs > 0)) return;
    setBounded(
        nameserverIpCache,
        getNameserverFamilyKey(hostname, gluePolicy, scope, family),
        { ips, failed, expiresAt: Date.now() + Math.min(ttlMs, NAMESERVER_IP_CACHE_TTL) },
        NAMESERVER_CACHE_MAX_ENTRIES
    );
}

// 確定的な解決失敗を短時間だけ記録する (同じ失敗する名前への再問い合わせ増幅を防ぐ)。
// 並行する別の解決が権威応答で得た結果を先に保存している場合は、それを失敗の記録で上書きしない
function cacheFamilyFailure(hostname, family, gluePolicy, scope) {
    const existing = getFamilyCacheEntry(hostname, gluePolicy, scope, family);
    if (existing && !existing.failed) return;
    cacheFamilyIPs(hostname, family, [], NAMESERVER_NEGATIVE_CACHE_TTL, gluePolicy, scope, true);
}

export function getCachedNameserverIPs(hostname, gluePolicy = 'strict', dependencies = {}) {
    const ips = getCachedFamilyIPs(hostname, gluePolicy, getCacheScope(dependencies), ADDRESS_FAMILIES);
    if (!ips) return null;
    const selected = dependencies.includeBlockedAddresses === true
        ? ips : filterAllowedAddresses(ips, dependencies);
    return selected.length > 0 ? selected : null;
}

export function cacheNameserverIPs(
    hostname,
    ips,
    ttlMs = NAMESERVER_IP_CACHE_TTL,
    gluePolicy = 'strict',
    dependencies = {}
) {
    if (!hostname || !Array.isArray(ips)) return;
    const validIps = ips.filter(isIpLiteral);
    if (validIps.length === 0 || !(ttlMs > 0)) return;
    // 渡された一覧を A / AAAA 両方の完全な結果として扱う
    const scope = getCacheScope(dependencies);
    for (const family of ADDRESS_FAMILIES) {
        const familyIps = validIps.filter(ip => isIPv6(ip) === (family === 'AAAA'));
        cacheFamilyIPs(hostname, family, familyIps, ttlMs, gluePolicy, scope);
    }
}

export function getKnownAddress(knownAddresses, hostname, family = 'any') {
    if (!knownAddresses || !hostname) return null;
    const normalized = normalizeDnsName(hostname);
    let val = null;
    if (knownAddresses instanceof Map) {
        val = knownAddresses.get(normalized) || knownAddresses.get(hostname);
    } else if (typeof knownAddresses === 'object') {
        // NS 名はリモートから与えられるため、`constructor` や `__proto__` 等のプロトタイプ上のプロパティを参照しない
        if (Object.hasOwn(knownAddresses, normalized)) {
            val = knownAddresses[normalized];
        } else if (Object.hasOwn(knownAddresses, hostname)) {
            val = knownAddresses[hostname];
        }
    }
    if (!val) return null;
    const list = (Array.isArray(val) ? val : [val]).filter(isIpLiteral);
    if (family === 'A' || family === 'IPv4') {
        const v4 = list.filter(ip => !isIPv6(ip));
        return v4.length > 0 ? v4 : null;
    }
    if (family === 'AAAA' || family === 'IPv6') {
        const v6 = list.filter(ip => isIPv6(ip));
        return v6.length > 0 ? v6 : null;
    }
    return list.length > 0 ? list : null;
}

// 指定されたサーバーから特定レコード (A / AAAA 等) を直接取得するヘルパー
export async function resolveRecordFromServer(
    name,
    serverIp,
    qTypes = ['A', 'AAAA'],
    dnsResponseCache = new Map(),
    queryOptions = {}
) {
    const types = Array.isArray(qTypes) ? qTypes : [qTypes || 'A'];
    const options = normalizeQueryOptions(queryOptions);
    const queryUDP = options.queryDirectlyUDP || queryDirectlyUDP;
    const cache = dnsResponseCache || new Map();

    const results = await Promise.all(
        types.map(async (type) => {
            const res = getBlockedAddressError(name, serverIp, type, 'udp', options) ||
                await queryUDP(name, serverIp, cache, type, options);
            if (res?.error || !res?.answers) return [];
            return res.answers
                .filter(record => record.type === type && normalizeDnsName(record.name) === normalizeDnsName(name))
                .map(record => record.data);
        })
    );

    return results.flat();
}

export function isValidReferral(
    delegatedZone,
    serverZone,
    queryName,
    { queryNamePolicy = 'ancestor', requireBelowServerZone = true } = {}
) {
    if (!['ancestor', 'exact', 'related'].includes(queryNamePolicy)) {
        throw new TypeError('queryNamePolicy must be ancestor, exact or related');
    }
    if (typeof requireBelowServerZone !== 'boolean') {
        throw new TypeError('requireBelowServerZone must be a boolean');
    }
    const zone = normalizeDnsName(delegatedZone);
    if (!zone) return false;
    const matchesQuery = queryNamePolicy === 'exact'
        ? zone === normalizeDnsName(queryName)
        : queryNamePolicy === 'related'
            ? hasParentChildRelationship(queryName, zone)
            : isSubdomainOrEqual(queryName, zone);
    if (!matchesQuery) return false;
    if (!requireBelowServerZone) return true;
    const parent = normalizeDnsName(serverZone);
    return !parent || (zone !== parent && isSubdomainOrEqual(zone, parent));
}

// ルートから委任を辿って解決し、レコードと TTL、および上限・中断で打ち切られていないかを返す
async function resolveFromRootDetailed(name, qType, dnsResponseCache, dependencies = {}) {
    const queryUDP = dependencies.queryDirectlyUDP || queryDirectlyUDP;
    const resolveIPv4 = dependencies.resolveHostnameIPv4Self || resolveHostnameIPv4Self;
    const resolveIPv6 = dependencies.resolveHostnameIPv6Self || resolveHostnameIPv6Self;
    const gluePolicy = dependencies.gluePolicy || 'strict';
    const limits = getResolutionLimits(dependencies);
    const budget = getResolutionBudget(dependencies);
    const cache = dnsResponseCache || dependencies.dnsResponseCache || dependencies.cache || new Map();
    // 入れ子の NS 名解決にも同じ応答キャッシュと問い合わせ予算を引き継ぐ
    const nestedDependencies = { ...dependencies, dnsResponseCache: cache, resolutionBudget: budget };
    const queryOptions = {
        ...(dependencies.queryOptions || {}),
        ...(dependencies.isAllowedServerIP !== undefined ? { isAllowedServerIP: dependencies.isAllowedServerIP } : {}),
        ...(dependencies.queryBudget !== undefined ? { queryBudget: dependencies.queryBudget } : {}),
        ...(dependencies.signal ? { signal: dependencies.signal } : {})
    };
    const limitHitsAtStart = budget.limitHits;
    let minTtl = null;
    const trackTtl = (record) => {
        if (typeof record?.ttl === 'number' && record.ttl >= 0) {
            minTtl = minTtl === null ? record.ttl : Math.min(minTtl, record.ttl);
        }
    };
    const isAborted = () => queryOptions.signal?.aborted === true;
    // definitive: 権威サーバーの応答で確定した結果 (レコードあり、または NODATA/NXDOMAIN)。
    // 到達不能・上限・中断などで得られなかった空の結果と区別する
    const done = (records, definitive = false) => ({
        records,
        definitive,
        ttlSeconds: minTtl,
        complete: !isAborted() && budget.limitHits === limitHitsAtStart
    });

    let queryName = normalizeDnsName(name);
    let currentServerIp;
    let currentServerZone;
    let candidateQueue;
    const restartFromRoot = () => {
        const [first, ...rest] = getRootServerCandidates(dependencies);
        currentServerIp = first.ip;
        currentServerZone = first.zone;
        candidateQueue = rest;
    };
    restartFromRoot();
    const visitedNames = new Set([queryName]);

    const resolveNsAddress = async (nsName, zone) => {
        const diagnostics = dependencies[resolutionDiagnostics];
        const nsDependencies = diagnostics
            ? {
                ...nestedDependencies,
                [resolutionDiagnostics]: {
                    ...diagnostics,
                    path: [...diagnostics.path, { zone, nsName }]
                }
            }
            : nestedDependencies;
        const v4 = await resolveIPv4(nsName, nsDependencies);
        if (isIpLiteral(v4)) return v4;
        if (isAborted()) return null;
        const v6 = await resolveIPv6(nsName, nsDependencies);
        return isIpLiteral(v6) ? v6 : null;
    };

    const useNextCandidate = async () => {
        while (candidateQueue.length > 0) {
            if (isAborted()) return false;
            const candidate = candidateQueue.shift();
            if (!isIpLiteral(candidate.ip) && budget.remaining <= 0) {
                budget.limitHits++;
                return false;
            }
            const ip = isIpLiteral(candidate.ip)
                ? candidate.ip
                : (candidate.nsName ? await resolveNsAddress(candidate.nsName, candidate.zone) : null);
            if (ip) {
                if (filterAllowedAddresses([ip], dependencies).length === 0) continue;
                if (budget.remaining <= 0) {
                    budget.limitHits++;
                    return false;
                }
                currentServerIp = ip;
                currentServerZone = candidate.zone;
                return true;
            }
        }
        return false;
    };

    // 問い合わせ総数は resolutionBudget で制限し、ここでは名前ごとの referral 段数と CNAME 段数を制限する
    let referralDepth = 0;
    let cnameCount = 0;
    while (true) {
        if (isAborted()) return done([]);
        if (getBlockedAddressError(queryName, currentServerIp, qType, 'udp', queryOptions)) {
            if (await useNextCandidate()) continue;
            return done([]);
        }
        if (!consumeResolutionBudget(budget)) return done([]);

        let res;
        try {
            res = await queryUDP(queryName, currentServerIp, cache, qType, queryOptions);
        } catch (e) {
            res = { error: 'QUERY_EXCEPTION', detail: e?.message };
        }
        if (res?.error === 'ABORTED') return done([]);
        if (res?.error === 'QUERY_LIMIT_EXCEEDED') {
            budget.limitHits++;
            return done([]);
        }
        const isErrorRcode = !res?.error && res?.rcode !== undefined &&
            res.rcode !== 'NOERROR' && res.rcode !== 'NXDOMAIN';
        // 宛先拒否など、サーバーの到達性と無関係な失敗では後回しの状態を変えない。
        // キャッシュから復元した結果も今回の到達性の観測ではないため対象外とする
        // 送信予算が尽きて再送できなかった失敗は経路依存の打ち切りとして扱い、ネガティブキャッシュさせない
        if (res?.retryBudgetExhausted) budget.limitHits++;
        if (currentServerZone === '.' && res && res.isCached !== true && !res.retryBudgetExhausted) {
            if (isErrorRcode || ['TIMEOUT', 'SOCKET_ERROR', 'SEND_ERROR'].includes(res.error)) {
                recordRootServerResult(currentServerIp, true);
            } else if (!res.error) {
                recordRootServerResult(currentServerIp, false);
            }
        }
        if (!res || res.error) {
            if (await useNextCandidate()) continue;
            return done([]);
        }

        // REFUSED / SERVFAIL などのエラー応答は AA 付きでも不在の証明にならず、含まれるレコードも信用できないため、
        // 応答や CNAME を処理する前に次の候補を試す
        if (isErrorRcode) {
            if (await useNextCandidate()) continue;
            return done([]);
        }

        const matchedAnswers = (res.answers || [])
            .filter(record => record.type === qType && normalizeDnsName(record.name) === queryName);
        if (matchedAnswers.length > 0) {
            matchedAnswers.forEach(trackTtl);
            return done(matchedAnswers.map(record => record.data), true);
        }

        const cname = (res.answers || []).find(record =>
            record.type === 'CNAME' && normalizeDnsName(record.name) === queryName);
        if (cname) {
            const cnameTarget = normalizeDnsName(cname.data);
            if (!cnameTarget || visitedNames.has(cnameTarget)) return done([]);
            if (++cnameCount > limits.maxCnameChain) {
                budget.limitHits++;
                return done([]);
            }
            trackTtl(cname);
            visitedNames.add(cnameTarget);
            referralDepth = 0;
            queryName = cnameTarget;
            restartFromRoot();
            continue;
        }

        if ((res.flags & dnsPacket.AUTHORITATIVE_ANSWER) !== 0) {
            return done([], true); // 権威応答だが対象レコードが無い (NODATA/NXDOMAIN)
        }

        const allNsRecords = (res.authorities || []).filter(r => r.type === 'NS');
        const delegatedZone = allNsRecords.length > 0 ? normalizeDnsName(allNsRecords[0].name) : '';
        if (allNsRecords.length === 0 || !isValidReferral(delegatedZone, currentServerZone, queryName)) {
            if (await useNextCandidate()) continue;
            return done([]);
        }
        const nsRecords = allNsRecords.filter(r => normalizeDnsName(r.name) === delegatedZone);
        if (++referralDepth > limits.maxReferralDepth) {
            budget.limitHits++;
            return done([]);
        }

        const nsNames = [...new Set(nsRecords.map(r => normalizeDnsName(r.data)).filter(Boolean))];
        const referralAddressByNsName = new Map();
        const referral = getReferralNameserverCandidates(nsRecords, res.additionals || [], delegatedZone, {
            gluePolicy, serverZone: currentServerZone
        });
        referral.addressRecords.forEach(record => {
            if (!isIpLiteral(record.data)) return;
            const key = normalizeDnsName(record.name);
            const addresses = referralAddressByNsName.get(key) || [];
            if (!addresses.includes(record.data)) addresses.push(record.data);
            referralAddressByNsName.set(key, addresses);
        });

        // 参照アドレスを持つ候補を優先し、無い候補は捨てずにフォールバック用に保持する。
        // knownAddresses が指定されていれば referral アドレスがない候補の事前解決アドレスとしても参照する。
        // NXNS 型の増幅を防ぐため、試行する候補数 (特に glue なしで自己解決する NS 名) には上限を設ける。
        const addressedCandidates = [];
        const gluelessCandidates = [];
        for (const nsName of nsNames) {
            const referralAddresses = referralAddressByNsName.get(nsName) || [];
            const knownAddresses = dependencies.knownAddresses
                ? getKnownAddress(dependencies.knownAddresses, nsName)
                : [];
            const addresses = new Set([...referralAddresses, ...(knownAddresses || [])]);
            if (addresses.size > 0) {
                for (const ip of addresses) {
                    if (filterAllowedAddresses([ip], dependencies).length === 0) continue;
                    if (addressedCandidates.length >= limits.maxCandidatesPerReferral) break;
                    addressedCandidates.push({ nsName, ip, zone: delegatedZone });
                }
            } else if (gluelessCandidates.length < limits.maxGluelessNsPerReferral) {
                gluelessCandidates.push({ nsName, ip: null, zone: delegatedZone });
            }
            if (addressedCandidates.length >= limits.maxCandidatesPerReferral &&
                gluelessCandidates.length >= limits.maxGluelessNsPerReferral) {
                break;
            }
        }
        candidateQueue = [...addressedCandidates, ...gluelessCandidates];

        // グルーが無い NS 名は再帰的に自己解決する (循環参照は resolveHostnameIPv4Self 側で検出)
        if (await useNextCandidate()) continue;
        return done([]);
    }
}

// ルートサーバーから委任を辿って name の qType レコードを自己解決する (フルサービスリゾルバのキャッシュを経由しない)。
export async function resolveRecordFromRoot(name, qType, dnsResponseCache, dependencies = {}) {
    const result = await resolveFromRootDetailed(name, qType, dnsResponseCache, dependencies);
    return result.records;
}

export async function resolveDnsServerAddressByType(
    dnsServer,
    preferIpv6 = false,
    resolutionDepth = 0,
    dependencies = {}
) {
    const normalized = normalizeDnsName(dnsServer);
    if (net.isIP(normalized)) {
        if (filterAllowedAddresses([normalized], dependencies).length === 0) {
            throw new Error(`DNS server address ${dnsServer} is rejected by isAllowedServerIP`);
        }
        return normalized;
    }
    if (resolutionDepth >= 5) {
        throw new Error('DNSサーバー名の解決で入れ子の委任が上限を超えました。');
    }

    const family = preferIpv6 ? 'AAAA' : 'A';
    const known = getKnownAddress(dependencies.knownAddresses, normalized, family);
    const allowedKnown = filterAllowedAddresses(known || [], dependencies);
    if (allowedKnown.length > 0) return allowedKnown[0];

    const cache = dependencies.dnsResponseCache || dependencies.cache || new Map();
    const resolver = dependencies.resolveRecordFromRoot || resolveRecordFromRoot;
    const addresses = await resolver(normalized, family, cache, {
        ...dependencies,
        resolvingStack: new Set(dependencies.resolvingStack || []).add(normalized)
    });
    const address = filterAllowedAddresses(addresses || [], dependencies).find(candidate =>
        net.isIP(candidate) === (preferIpv6 ? 6 : 4));
    if (address) return address;
    throw new Error(`DNSサーバー名 ${dnsServer} の ${family} レコードが見つかりませんでした。`);
}

export async function resolveDnsServerAddress(
    dnsServer,
    preferIpv6 = false,
    resolutionDepth = 0,
    dependencies = {}
) {
    try {
        return await resolveDnsServerAddressByType(dnsServer, preferIpv6, resolutionDepth, dependencies);
    } catch (error) {
        if (preferIpv6) throw error;
        try {
            return await resolveDnsServerAddressByType(dnsServer, true, resolutionDepth, dependencies);
        } catch {
            throw error;
        }
    }
}

// NS 名のアドレス解決の共通処理 (循環・深さ上限・ネガティブキャッシュ・Singleflight・TTL に基づくキャッシュ)。
// family: 'A' | 'AAAA' | 'ANY'。成功時は IP の配列、失敗時は null を返す。
async function resolveNameserverAddresses(normalized, dependencies, family) {
    const gluePolicy = dependencies.gluePolicy || 'strict';
    const scope = getCacheScope(dependencies);
    const limits = getResolutionLimits(dependencies);

    const resolvingStack = dependencies.resolvingStack || new Set();
    if (resolvingStack.has(normalized)) {
        const diagnostics = dependencies[resolutionDiagnostics];
        if (diagnostics) {
            const previous = diagnostics.path.slice(0, -1).findIndex(step => step.nsName === normalized);
            const cycle = diagnostics.path.slice(previous + 1);
            if (cycle.length > 0) {
                const key = JSON.stringify(cycle);
                if (!diagnostics.keys.has(key)) {
                    diagnostics.keys.add(key);
                    diagnostics.cycles.push(cycle);
                }
            }
        }
        markLimitHit(dependencies);
        return null; // 循環参照 (グルーレコード不足の可能性)
    }
    if (resolvingStack.size >= limits.maxNsResolutionDepth) {
        markLimitHit(dependencies);
        return null; // glue なし NS 名の入れ子が深すぎる (NXNS 型の増幅対策)
    }
    const families = family === 'ANY' ? ADDRESS_FAMILIES : [family];
    const includeBlockedAddresses = family === 'ANY' && dependencies.includeBlockedAddresses === true;
    // 必要な種別がすべてキャッシュ済み (解決失敗の記録を含む) で、使えるアドレスが 1 つもなければ再解決しない
    const diagnostics = dependencies[resolutionDiagnostics];
    const knownEntries = families.map(type => diagnostics ? null : getFamilyCacheEntry(normalized, gluePolicy, scope, type));
    if (knownEntries.every(Boolean)) {
        const knownIps = knownEntries.flatMap(entry => entry.ips);
        const usableIps = includeBlockedAddresses ? knownIps : filterAllowedAddresses(knownIps, dependencies);
        if (usableIps.length === 0) return null;
    }
    const queryBudget = dependencies.queryBudget ?? dependencies.queryOptions?.queryBudget;
    const resolutionKey = `${getNameserverResolutionKey(normalized, gluePolicy, scope)}|${family}|includeBlocked:${includeBlockedAddresses ? 1 : 0}|budget:${getIdentity(queryBudget)}`;
    const shareInFlight = !diagnostics && !dependencies.signal && !dependencies.queryOptions?.signal;
    if (shareInFlight && inFlightNameserverResolutions.has(resolutionKey)) {
        const shared = await inFlightNameserverResolutions.get(resolutionKey);
        // 合流先の失敗は別の解決経路の上限による打ち切りかもしれないため、呼び出し側でキャッシュさせない
        if (!shared) markLimitHit(dependencies);
        return shared;
    }

    const budget = getResolutionBudget(dependencies);
    const childDependencies = {
        ...dependencies,
        includeBlockedAddresses: false,
        resolvingStack: new Set(resolvingStack).add(normalized),
        resolutionBudget: budget
    };

    const promise = (async () => {
        const dnsResponseCache = dependencies.dnsResponseCache || dependencies.cache || new Map();
        // ANY で片方の種別だけがキャッシュ済みなら、それを再利用して欠けている種別だけを解決する
        const cachedEntries = families.map((type) => {
            const entry = family === 'ANY' && !diagnostics ? getFamilyCacheEntry(normalized, gluePolicy, scope, type) : null;
            return entry && !entry.failed ? entry : null;
        });
        const reusedEntries = cachedEntries.every(Boolean) ? [] : cachedEntries.filter(Boolean);
        const qTypes = families.filter((type, index) => !reusedEntries.includes(cachedEntries[index]));
        const results = await Promise.all(qTypes.map(qType =>
            resolveFromRootDetailed(normalized, qType, dnsResponseCache, childDependencies)));
        const recordsByType = results.map(result => result.records.filter(isIpLiteral));
        const ips = families.flatMap((type, index) => reusedEntries.includes(cachedEntries[index])
            ? cachedEntries[index].ips
            : recordsByType[qTypes.indexOf(type)]);
        const allowedIps = filterAllowedAddresses(ips, dependencies);
        const isConclusive = results.every(result => result.complete) && !dependencies.signal?.aborted;
        if (ips.length > 0) {
            // 片方のアドレス種別が予算で打ち切られた結果を、完全な NS アドレス一覧として保存しない。
            if (queryBudget?.exhausted) {
                return includeBlockedAddresses ? ips : (allowedIps.length > 0 ? allowedIps : null);
            }
            // 再利用したキャッシュの残り時間も含めた最小値を使い、合成した結果をキャッシュの期限より長く固定しない
            const ttlMs = Math.min(
                NAMESERVER_IP_CACHE_TTL,
                ...results.map(result => result.ttlSeconds).filter(ttl => ttl !== null).map(ttl => ttl * 1000),
                ...reusedEntries.map(entry => entry.expiresAt - Date.now())
            );
            // 権威応答で確定した種別だけを保存する。一時的な失敗で空になった種別は保存せず、次回に再解決させる。
            // ただし使えるアドレスが 1 つも無い場合は、失敗した種別も短時間記録して再解決の繰り返しを防ぐ
            if (!diagnostics) results.forEach((result, index) => {
                if (result.definitive) {
                    cacheFamilyIPs(normalized, qTypes[index], recordsByType[index], ttlMs, gluePolicy, scope);
                } else if (isConclusive && allowedIps.length === 0) {
                    cacheFamilyFailure(normalized, qTypes[index], gluePolicy, scope);
                }
            });
            return includeBlockedAddresses ? ips : (allowedIps.length > 0 ? allowedIps : null);
        }
        // 上限や中断で打ち切られた失敗は経路依存のためキャッシュせず、確定的な失敗のみ短時間キャッシュする
        if (isConclusive && !diagnostics) {
            results.forEach((result, index) => {
                if (result.definitive) {
                    // 権威応答で不在が確定した種別 (NODATA / NXDOMAIN)
                    cacheFamilyIPs(normalized, qTypes[index], [], NAMESERVER_NEGATIVE_CACHE_TTL, gluePolicy, scope);
                } else {
                    cacheFamilyFailure(normalized, qTypes[index], gluePolicy, scope);
                }
            });
        }
        return null;
    })();

    if (shareInFlight) inFlightNameserverResolutions.set(resolutionKey, promise);
    try {
        return await promise;
    } finally {
        if (shareInFlight) inFlightNameserverResolutions.delete(resolutionKey);
    }
}

// NS 名の IP アドレス解決専用の入り口。グルー不足時の再帰呼び出しで循環参照を検出する。
export async function resolveHostnameIPv4Self(hostname, dependencies = {}) {
    const normalized = normalizeDnsName(hostname);
    const gluePolicy = dependencies.gluePolicy || 'strict';
    if (net.isIP(normalized)) {
        return !isIPv6(normalized) && filterAllowedAddresses([normalized], dependencies).length > 0 ? normalized : null;
    }

    const known = getKnownAddress(dependencies.knownAddresses, normalized, 'A');
    const allowedKnown = filterAllowedAddresses(known || [], dependencies);
    if (allowedKnown.length > 0) return allowedKnown[0];

    const cached = dependencies[resolutionDiagnostics]
        ? null : getCachedFamilyIPs(normalized, gluePolicy, getCacheScope(dependencies), ['A']);
    const cachedV4 = filterAllowedAddresses(cached || [], dependencies)[0];
    if (cachedV4) return cachedV4;

    const ips = await resolveNameserverAddresses(normalized, dependencies, 'A');
    return ips?.find(ip => !isIPv6(ip)) || null;
}

// NS 名の IPv6 アドレス解決専用の入り口。IPv4 glue が無い委任でも AAAA glue/応答を辿れるようにする。
export async function resolveHostnameIPv6Self(hostname, dependencies = {}) {
    const normalized = normalizeDnsName(hostname);
    const gluePolicy = dependencies.gluePolicy || 'strict';
    if (net.isIP(normalized)) {
        return isIPv6(normalized) && filterAllowedAddresses([normalized], dependencies).length > 0 ? normalized : null;
    }

    const known = getKnownAddress(dependencies.knownAddresses, normalized, 'AAAA');
    const allowedKnown = filterAllowedAddresses(known || [], dependencies);
    if (allowedKnown.length > 0) return allowedKnown[0];

    const cached = dependencies[resolutionDiagnostics]
        ? null : getCachedFamilyIPs(normalized, gluePolicy, getCacheScope(dependencies), ['AAAA']);
    const cachedV6 = filterAllowedAddresses(cached || [], dependencies)[0];
    if (cachedV6) return cachedV6;

    const ips = await resolveNameserverAddresses(normalized, dependencies, 'AAAA');
    return ips?.find(ip => isIPv6(ip)) || null;
}

// フルサービスリゾルバ (OS のスタブリゾルバ経由) には依存せず、ルートサーバーから自前で NS 名を解決する。
export async function resolveServerIPs(nsName, dependencies = {}) {
    const normalized = normalizeDnsName(nsName);
    const gluePolicy = dependencies.gluePolicy || 'strict';
    const selectAddresses = ips => dependencies.includeBlockedAddresses === true
        ? ips : filterAllowedAddresses(ips, dependencies);
    if (net.isIP(normalized)) {
        const allowed = selectAddresses([normalized]);
        return allowed.length > 0 ? allowed : null;
    }

    const known = getKnownAddress(dependencies.knownAddresses, normalized);
    const allowedKnown = selectAddresses(known || []);
    if (allowedKnown.length > 0) return allowedKnown;

    // getCachedNameserverIPs は同じ基準で選別済みの一覧 (空なら null) を返す
    const cached = dependencies[resolutionDiagnostics] ? null : getCachedNameserverIPs(normalized, gluePolicy, dependencies);
    if (cached) return cached;

    return resolveNameserverAddresses(normalized, dependencies, 'ANY');
}

// 観測した循環経路を返すため、経路情報を持たない NS アドレスキャッシュと並行解決を利用しない。
export async function resolveServerIPsDetailed(nsName, dependencies = {}) {
    const diagnostics = { path: [], cycles: [], keys: new Set() };
    const addresses = await resolveServerIPs(nsName, { ...dependencies, [resolutionDiagnostics]: diagnostics });
    return { addresses, circularDependencies: diagnostics.cycles };
}
