# dns-self-resolver

OS のスタブリゾルバ（フルサービスリゾルバ）に頼らず、ルート DNS サーバーから委任をたどって DNS レコードやネームサーバーの IP アドレスを解決する Node.js ライブラリです。

[dns-delegation-check](https://github.com/yoshigoto/dns-delegation-check) と [dnssec-validator](https://github.com/yoshigoto/dnssec-validator) で共通していた DNS 通信、応答キャッシュ、ネームサーバー解決の処理をまとめています。

## 動作要件

- Node.js 18 以降

## インストール

```bash
npm install git+https://github.com/yoshigoto/dns-self-resolver.git
```

## 主な機能

- `queryDirectlyUDP` / `queryDirectlyTCP`: 指定した DNS サーバーへ直接問い合わせます。EDNS、応答がない場合の UDP 再送、FORMERR を受けた場合の EDNS なし再試行、UDP 応答が切り詰められた場合の TCP フォールバックに対応しています。
- `resolveRecordFromRoot`: ルートサーバーから委任をたどり、指定したレコードを解決します。CNAME の追跡、サーバー候補の切り替え、問い合わせ予算、キャンセルに対応しています。
- `resolveServerIPs` / `resolveHostnameIPv4Self` / `resolveHostnameIPv6Self`: ネームサーバー名の IP アドレスを、ルートからたどって解決します。glue がない場合は再帰的に解決します。
- `resolveServerIPsDetailed`: NS 名のアドレスと、解決中に観測した循環依存の経路を返します。
- `resolveRecordFromServer`: 指定した DNS サーバーからレコードを取得します。
- `resolveDnsServerAddressByType` / `resolveDnsServerAddress`: DNS サーバー名を指定したアドレス種別で解決します。後者は IPv4 を優先し、取得できない場合は IPv6 を試します。
- `getReferralAddressRecords` / `isInBailiwickGlue` など: 委任応答から利用可能な glue を判定します。
- `classifyReferralAddressRecords`: NS 名に対応する ADDITIONAL の A/AAAA を `in-domain`、`sibling`、`unrelated` に分類します。解決候補への採用とは独立した処理です。
- `isValidReferral` / `getReferralNameserverCandidates`: referral の名前関係を判定し、選択した glue 方針に沿って NS ごとのアドレス候補を組み立てます。
- `isPublicDnsServerAddress`: 公開権威 DNS 向けの問い合わせ先アドレスを判定します。
- `createQueryBudget`: 再送・TCP フォールバックを含む送信回数の共有予算を作ります。

## 使い方

### DNS サーバーへの直接問い合わせ

```js
import { queryDirectlyUDP } from 'dns-self-resolver';

const cache = new Map();
const response = await queryDirectlyUDP('example.com', '198.41.0.4', cache, 'NS');

if (response.error) {
  console.error(response.error, response.detail);
} else {
  console.log(response.answers);
}
```

第 5 引数には問い合わせオプションを指定できます。

```js
const dnssecResponse = await queryDirectlyUDP('com', '198.41.0.4', cache, 'DS', {
  useEdns: true,
  dnssecOk: true,
  udpPayloadSize: 1232,
  udpPort: 5353,
  tcpPort: 5353,
  timeoutMs: 5000,
  signal: AbortSignal.timeout(30000)
});
```

`udpPort` と `tcpPort` は問い合わせ先のポート（1〜65535）です。UDP 応答は送信元アドレスとポートも照合します。UDP の第 5 引数には従来どおり `useEdns` の boolean も指定できます。

### ルートからのレコード解決

```js
import { resolveRecordFromRoot } from 'dns-self-resolver';

const cache = new Map();
const addresses = await resolveRecordFromRoot('example.com', 'A', cache, {
  queryOptions: { timeoutMs: 2000 },
  signal: AbortSignal.timeout(30000)
});
```

`queryOptions.timeoutMs` は 1 回の問い合わせのタイムアウトです。解決処理全体を中断するには `signal` を指定してください。中断すると進行中のソケットを閉じ、後続サーバーへの再試行も停止します。`Promise.race` だけでは、タイムアウト後も内部の問い合わせが続くことがあります。

### NS 名の循環依存の診断

```js
import { resolveServerIPsDetailed } from 'dns-self-resolver';

const { addresses, circularDependencies } = await resolveServerIPsDetailed('ns.a.example', {
  dnsResponseCache: new Map()
});
// 例: circularDependencies = [[
//   { zone: 'a.example', nsName: 'ns.b.example' },
//   { zone: 'b.example', nsName: 'ns.a.example' }
// ]]
```

`addresses` は `resolveServerIPs` と同じ IP アドレス配列または `null` です。`circularDependencies` は、同じ NS 名を解決経路上で再び必要としたときの経路の配列です。各要素は、委任された `zone` の到達に解決を試みた `nsName` を示し、名前は小文字・末尾ドットなしです。複数ゾーン間の循環だけでなく、同一ゾーン内の自己依存も含みます。同じ経路は重複しません。

これは実際に試した経路の観測結果であり、ゾーン全体の網羅的な依存関係ではありません。別の候補で解決に成功しても循環が記録される場合があります。一方、使用可能な glue や `knownAddresses` がある場合、優先候補の成功、深さ・問い合わせの上限、中断などによって、循環経路を試さず空になる場合があります。空配列は循環が存在しないことの証明ではありません。`gluePolicy` や宛先ポリシーなどは通常の解決と同じです。

診断では経路情報を持たない NS アドレスキャッシュと並行解決の合流を使わず、同キャッシュへの保存もしません。そのため通常の `resolveServerIPs` より問い合わせが増えることがあります。DNS 応答キャッシュと問い合わせ予算は通常どおり利用します。

### ルートサーバーの選択

解決の起点には、組み込みのルートヒント（a〜m の 13 サーバーの IPv4 / IPv6 アドレス。`ROOT_SERVERS`、`ROOT_SERVER_IPS`、`ROOT_SERVER_IPV6_ADDRESSES`）を使います。一般的なフルサービスリゾルバと同様に、特定のサーバーへ問い合わせを集中させません。

- 解決のたび（CNAME をたどってルートからやり直すときも含む）に、全アドレスを無作為な順に並べて先頭から試します。
- IPv6 のルートサーバーは、ホストがグローバル IPv6 アドレスを持つ場合にだけ候補に含めます。
- タイムアウト・送信失敗・エラー応答（`REFUSED`、`SERVFAIL` など）になったルートサーバーは、`ROOT_SERVER_FAILURE_BACKOFF_MS`（既定 60 秒）の間、候補の末尾に回します。

ルートヒントは固定値で、priming（`. NS` の問い合わせによる更新）や応答時間に基づく選択は行いません。

独自のルートや、決まった順序が必要なテストでは、アドレス一覧を指定できます。指定した場合は並べ替えず、その順序のまま試します。

```js
import { ROOT_SERVER_IPS, resolveRecordFromRoot, setDefaultRootServers } from 'dns-self-resolver';

// 解決ごとに指定する
await resolveRecordFromRoot('example.com', 'A', cache, { rootServers: ['198.41.0.4'] });

// プロセス全体の既定値を差し替える (null で組み込みのルートヒントに戻す)
setDefaultRootServers(ROOT_SERVER_IPS);
```

`dependencies.rootServers` は `setDefaultRootServers` より優先します。IP アドレスリテラル以外を含む一覧や空の一覧は `TypeError` になります。`ROOT_SERVER_BOOTSTRAP_IP`（a.root-servers.net の IPv4 アドレス）は互換性のために残していますが、解決の起点として固定では使いません。

### glue の利用方針

`resolveRecordFromRoot` の `dependencies.gluePolicy` で glue の利用方針を指定できます。

- `strict`（既定）: 委任先ゾーン内の glue を利用します。ルートから TLD への referral では、ルートが返す TLD ネームサーバーのアドレスも利用します。
- `in-domain-only`: ルート referral も例外にせず、委任先ゾーン内の glue のみ利用します。親が保持する委任情報を調べる委任チェッカー向けの方針です。
- `allow-sibling`: 問い合わせ中のサーバーゾーン配下にある sibling glue も利用します。RFC 9471 §2.3 の循環 sibling 委任が必要な場合に指定してください。

`getReferralAddressRecords(additionals, nsNames, delegatedZone, gluePolicy, serverZone)` でも同じ方針を指定できます。既存の `strict` と `allow-sibling` の採用動作は変更していません。分類が同じでも、ポリシーに応じて採用するレコードは異なります。たとえばルートが返す TLD ゾーン外の NS アドレスは `sibling` に分類され、`strict` では採用し、`in-domain-only` では採用しません。

```js
import { classifyReferralAddressRecords, getReferralAddressRecords } from 'dns-self-resolver';

const classified = classifyReferralAddressRecords(additionals, nsNames, delegatedZone, parentZone);
const candidates = getReferralAddressRecords(
  additionals, nsNames, delegatedZone, 'in-domain-only', parentZone
);
```

分類結果は `{ inDomainGlueRecords, siblingGlueRecords, unrelatedAddressRecords }` です。NS 名に対応しないレコードや A/AAAA 以外はどの配列にも含めません。名前は大文字・小文字と末尾ドットを正規化して比較し、元のレコードと順序を維持します。DNS 応答は変更しません。親ゾーンには実際に応答したサーバーのゾーンを渡してください（ルートは `'.'` または `''`）。省略時のみ、従来の診断処理との互換性のため委任先名から左端のラベルを除いた名前を使います。この省略時の値は実際のゾーンカットを探索した結果ではありません。

### referral の妥当性と NS 候補

```js
import { isValidReferral, getReferralNameserverCandidates } from 'dns-self-resolver';

if (isValidReferral(delegatedZone, serverZone, queryName)) {
  const { addressRecords, candidates } = getReferralNameserverCandidates(
    nsRecords, additionals, delegatedZone,
    { gluePolicy: 'strict', serverZone, addressTypes: ['A', 'AAAA'] }
  );
}
```

`isValidReferral(delegatedZone, serverZone, queryName, policy)` は名前関係だけを判定する純粋関数です。名前の大小文字と末尾ドットを正規化し、空またはルートの委任先は拒否します。AA、rcode、CNAME/DNAME、SOA、NS レコードの所属ゾーン、探索履歴は呼び出し側で確認してください。

| ポリシー | 既定値 | 意味 |
|---|---|---|
| `queryNamePolicy` | `ancestor` | 委任先が問い合わせ名の祖先または同一であることを要求します。`exact` は同一だけ、`related` は祖先・子孫・同一を許可します。 |
| `requireBelowServerZone` | `true` | 委任先が現在のサーバーゾーンの真の子孫であることを要求します。サーバーゾーン `'.'` / `''` はルートとして扱います。 |

既定値は従来の自己解決と同じで、上向き・横向き・同一ゾーンへの referral を拒否します。`requireBelowServerZone: false` はサーバーゾーンとの関係を判定しない診断用の指定です。特に `related` は不正な委任経路も観測する用途のため、一般の自己解決にそのまま利用しないでください。不正なポリシーは `TypeError` になります。

`getReferralNameserverCandidates(nsRecords, additionals, delegatedZone, options)` は通信・自己解決・宛先許可判定を行いません。呼び出し側で選んだ NS レコードを渡してください。`gluePolicy` と `serverZone` は `getReferralAddressRecords` と同じ意味・既定値で、`addressTypes` は `['A', 'AAAA']` が既定です。A または AAAA 以外の指定は `TypeError` になります。

戻り値は `{ addressRecords, candidates }` です。`addressRecords` は採用可能な ADDITIONAL のレコードを元の順序で保持し、`candidates` は NS ごとの `{ nsRecord, nsName, addressRecords }` を NS の順序で返します。`nsName` のみ正規化し、元のレコード参照・重複を保持します。glue のない NS も空の `addressRecords` を持つ候補として残します。非 NS レコードは候補にしません。非公開・不正なアドレスデータは診断を妨げないよう削除せず、宛先ポリシー・重複除去・候補数制限・送信前検査は別途適用してください。

ゾーン頂点探索全体は共通化しません。委任チェッカーの探索は `exact`、診断追跡は `related`（いずれも `requireBelowServerZone: false`）を選び、`in-domain-only` と A/AAAA の複数候補を維持します。DNSSEC 側の SOA 探索は既定の `ancestor` と下位ゾーン判定、`strict` と A の候補を選び、in-domain glue 優先・1候補の選択をアプリ側に残します。SOA の採用、親子同居、循環・繰り返し判定、診断表示も各アプリ側の責務です。

## 問い合わせオプション

| オプション | 既定値 | 説明 |
|---|---:|---|
| `useEdns` | `true` | EDNS を有効にします。 |
| `dnssecOk` | `false` | EDNS の DO ビットを設定します。 |
| `udpPayloadSize` | `1232` | EDNS の UDP ペイロードサイズです。 |
| `udpPort` | `53` | 問い合わせ先の UDP ポートです。 |
| `tcpPort` | `53` | 問い合わせ先の TCP ポートです。 |
| `timeoutMs` | `5000` | 1 回の問い合わせのタイムアウト（ミリ秒）です。 |
| `signal` | なし | 問い合わせまたは解決処理を中断する `AbortSignal` です。 |
| `use0x20` | `true` | UDP の質問名の大文字・小文字をランダム化します。 |
| `udpTries` | `3` | 応答がない場合の再送を含む、UDP の送信回数です。`1` で再送しません。 |
| `udpRetryIntervalMs` | `1000` | 最初の再送までの待ち時間（ミリ秒）です。再送のたびに 2 倍にします。 |
| `isAllowedServerIP` | なし | 問い合わせ先 IP アドレスを受け取り、許可する場合に `true` を返す同期関数です。 |
| `queryBudget` | なし | `createQueryBudget(maxQueries)` で作った、DNS メッセージ送信回数の共有予算です。 |

`queryDirectlyUDP` と `queryDirectlyTCP` は、指定された DNS サーバーが IPv4 または IPv6 のアドレスリテラルであることを要求します。ホスト名を渡す場合は、先に `resolveDnsServerAddress` などで IP アドレスへ解決してください。

### 送信回数の共有予算

```js
import { createQueryBudget, queryDirectlyUDP, resolveServerIPs } from 'dns-self-resolver';

const queryBudget = createQueryBudget(1000);
const cache = new Map();
const controller = new AbortController();
const dependencies = { queryBudget, signal: controller.signal, dnsResponseCache: cache };
const addresses = await resolveServerIPs('ns.example.com', dependencies);
if (!addresses?.length) throw new Error('NS address resolution failed');
const response = await queryDirectlyUDP('example.com', addresses[0], cache, 'NS', {
  queryBudget, signal: controller.signal
});
```

同じ検査のすべての問い合わせに同じ予算オブジェクトを渡してください。直接問い合わせと `resolveRecordFromServer` では第 5 引数、ルート・NS 自己解決では `dependencies.queryBudget`（または `dependencies.queryOptions.queryBudget`）に指定します。両方ある場合は前者を優先します。入れ子の NS 解決、EDNS / 0x20 再試行、TCP フォールバックにも引き継ぎます。差し替えた問い合わせ関数は、受け取った `queryBudget` と `signal` を実トランスポートへ渡す必要があります。

UDP の `send` / TCP の DNS メッセージ `write` の直前に `remaining` を 1 減らします。UDP と TCP の取得はそれぞれ 1 回、UDP の再送も 1 回ずつ、A と AAAA も別々に数えます。送信処理に渡した後の失敗では予算を戻しません。バイト数、TCP 接続のハンドシェイク、OS による TCP 再送の回数は数えません。キャッシュ利用、送信前のキャンセル・宛先拒否・入力不備では減らしません。

同じ予算の並行 UDP 問い合わせは合流して 1 送信として数えます。異なる予算間では問い合わせと NS 自己解決の合流を分離し、片方の検査がもう片方の予算を消費しないようにします。完了した応答キャッシュは予算が異なっていても再利用できます。

残り 0 で新たな送信が必要になると、送信せず `QUERY_LIMIT_EXCEEDED`（`retryable: false`）を返し、`exhausted` を `true` にします。このエラーはキャッシュしません。最後の許可された送信を行っただけでは `exhausted` は立たず、残り 0 でもキャッシュは利用できます。自己解決の戻り値規約は変わりませんが、予算で打ち切られた結果を NS のネガティブキャッシュや完全なアドレス一覧として保存しません。アプリは `queryBudget.exhausted` を確認し、結果が不完全であることを表示してください。

省略時は送信予算を強制しません。`maxQueries` は 0 以上の安全な整数で、不正な値は `TypeError` になります。時間制限・クライアント切断時のキャンセルは、アプリが作った `AbortSignal` を併用してください。

### 問い合わせ先のポリシー

ライブラリの既定動作は公開 IP 限定ではありません。社内 DNS やループバック上のテストサーバーにも利用できます。公開 DNS を調べるアプリでは、共通のポリシーを明示的に選択してください。

```js
import { isPublicDnsServerAddress, queryDirectlyUDP, resolveServerIPs } from 'dns-self-resolver';

const cache = new Map();
const policy = { isAllowedServerIP: isPublicDnsServerAddress };
const response = await queryDirectlyUDP('example.com', '198.41.0.4', cache, 'NS', policy);
const addresses = await resolveServerIPs('ns.example.com', {
  ...policy,
  dnsResponseCache: cache
});
```

`isPublicDnsServerAddress` は IPv4 の内部・特殊用途範囲を除外し、IPv6 は `2000::/3` 内に限定して Teredo、ベンチマーク、ORCHID / ORCHIDv2、文書用、6to4 の範囲を除外します。IPv4-mapped、NAT64、ULA、リンクローカル、マルチキャスト、`%` 付きアドレスも許可しません。これは公開権威 DNS 向けの保守的な方針であり、すべての特殊用途アドレスの到達可能性を分類するものではありません。アドレス割り当ての変更に応じてライブラリ側の一覧を更新します。

独自の同期判定関数も指定できます。直接問い合わせでは第 5 引数、自己解決では `dependencies.isAllowedServerIP`（または `dependencies.queryOptions.isAllowedServerIP`）に指定します。両方ある場合は前者を優先します。ポリシーは入れ子の NS 解決、glue から得た宛先、EDNS / 0x20 再試行、TCP フォールバックに引き継がれ、送信前と応答キャッシュの参照前に判定されます。NS アドレス解決では、リテラル・既知アドレス・キャッシュ・解決結果から拒否対象を除外します。ポリシーごとにキャッシュと並行問い合わせの共有範囲も分離します。

拒否された直接問い合わせは `BLOCKED_ADDRESS`（`retryable: false`）を返し、拒否結果はキャッシュしません。NS アドレス解決は既存の戻り値規約に従い、許可されたアドレスがなければ `null` または例外となります。`resolveRecordFromRoot` は許可された経路で取得できなければ空配列を返します。判定関数には同じ関数インスタンスを再利用することを推奨します。

委任診断などで拒否された最終アドレスも必要な場合、`resolveServerIPs` に `dependencies.includeBlockedAddresses: true` を指定できます。戻り値には最終的な A/AAAA 応答・既知アドレス・キャッシュに含まれる拒否対象も残りますが、解決途中の問い合わせ先や glue 候補には同じ宛先ポリシーが適用されます。このオプションは入れ子の NS 解決には引き継がれません。呼び出し側は戻り値を診断用に分類し、実際の問い合わせには必ず宛先ポリシーを適用してください。既定の戻り値は引き続き許可されたアドレスのみです。

## エラー

`queryDirectlyUDP` / `queryDirectlyTCP` は、通常の問い合わせ失敗を例外ではなく次の形式のオブジェクトで返します。

```js
{
  error: 'TIMEOUT',
  name: 'example.com',
  serverIp: '192.0.2.1',
  qType: 'A',
  transport: 'udp',
  retryable: true,
  detail: '...' // ある場合のみ
}
```

`error` には `TIMEOUT`、`ABORTED`、`QUERY_LIMIT_EXCEEDED`、`SOCKET_ERROR`、`SEND_ERROR`、`DECODE_ERROR` などが入ります。`serverIp` が IP アドレスリテラルでない場合やポートが範囲外の場合は、ソケットを作成せず `SEND_ERROR`（`retryable: false`）を返します。TCP で応答を受け取る前に接続が閉じられた場合は、タイムアウトを待たずに `SOCKET_ERROR`（`retryable: true`）を返します。

### UDP の再送

UDP で応答がない場合は、パケットロスを無応答と誤認しないよう、同じ問い合わせを再送します。送信回数は dig の `+tries=3` に合わせた 3 回で、待ち時間は 1 秒、2 秒と倍々に伸ばします。全体は `timeoutMs` に収めるため、既定値では 0 秒・1 秒後・3 秒後に送信し、5 秒で `TIMEOUT` になります（待ち時間は 1 秒 → 2 秒 → 2 秒）。1 回の問い合わせにかかる最大時間は再送の導入前と変わりません。

- 再送は同じソケットから同じトランザクション ID・同じ質問名（0x20 の大文字・小文字も同じ）で送ります。遅れて届いた先行分への応答もそのまま受理します。
- `timeoutMs` までに送れない再送は行いません（例: `timeoutMs: 2000` では 0 秒と 1 秒後の 2 回）。
- 再送も `queryBudget` を 1 ずつ消費します。予算が尽きた場合は再送せず、送信済みの問い合わせへの応答を待ちます。そのまま応答がなかった場合の結果には `retryBudgetExhausted: true` が付き、予算に依存する失敗としてキャッシュしません（NS 名のネガティブキャッシュにも使いません）。
- 再送した場合は、結果（成功・`TIMEOUT`・再送後の TCP フォールバック）に UDP の送信回数 `udpAttempts` が付きます。1 回で応答があった場合は付きません。
- `udpTries` / `udpRetryIntervalMs` に `undefined` を渡した場合は既定値を使います。
- TCP には再送はありません（OS の TCP 再送に任せます）。

UDP では、不正なデータグラムを受け取っても問い合わせを打ち切らず、正しい応答を待ちます。送信元・トランザクション ID・QR ビットの検証を通過した応答でデコードに失敗し、その後も正しい応答が届かずタイムアウトした場合は `DECODE_ERROR` を返します（大文字・小文字の不一致による 0x20 なし再試行の条件も満たす場合は、再試行を優先します）。送信元や ID が一致しない応答だけを受け取った場合は `TIMEOUT` を返します。UDP から TCP へのフォールバック自体が例外で失敗した場合は `TCP_FALLBACK_ERROR` を返します。このエラー形式には `retryFrom: 'udp-truncated'` と `isFallback: true` が含まれます。

## キャッシュ

問い合わせ結果のキャッシュには、呼び出し側が用意した `Map` を渡します。

- `NOERROR` の応答（NODATA を含む）と、SOA を含む `NXDOMAIN` の応答をキャッシュします。期間は、応答内の answer / authority レコード TTL の最小値と上限（既定 30 秒）の小さい方です。否定応答では RFC 2308 に従い、AUTHORITY の SOA の MINIMUM も上限にします。対象レコードに TTL がない場合は上限を使い、TTL が 0 の場合はキャッシュをすぐ期限切れにします。
- SOA のない `NXDOMAIN` は保持期間を決められないためキャッシュしません。`SERVFAIL` や `REFUSED` などの応答もキャッシュしません。
- タイムアウトは既定 2 秒、その他の一時的な失敗も短時間キャッシュします。失敗を長時間固定しないよう、無期限にはキャッシュしません。
- キャッシュキーは問い合わせ先、名前、レコード種別、ポート、EDNS / DO の設定、タイムアウトごとに分かれます。
- UDP の同一問い合わせが応答待ちの間に重複した場合は 1 回にまとめます。別々の `Map` を渡した呼び出し元にも、結果をそれぞれのキャッシュへ反映します。
- キャッシュから復元した結果（`isCached: true`）の `transport`、`retryFrom` / `isFallback`、`retryWithoutEdns`、`caseRandomizationFallback` は、その応答を最初に取得したときの経路を表します。EDNS なしの再試行で得た結果は元の問い合わせのキーにも保存するため、同じ問い合わせで FORMERR を受け直すことはありません。

エントリ数の上限は既定で `DNS_RESPONSE_CACHE_MAX_ENTRIES`（10,000 件）です。変更する場合は `createDnsResponseCache(maxEntries)` で作ったキャッシュを渡してください。

```js
import { createDnsResponseCache, queryDirectlyUDP } from 'dns-self-resolver';

const cache = createDnsResponseCache(20000);
const response = await queryDirectlyUDP('example.com', '198.41.0.4', cache, 'NS');
```

ネームサーバー IP のキャッシュは A と AAAA を別々に保持し、権威応答で確定した種別（レコードなしを含む）だけを保存します。`resolveServerIPs` は両方がキャッシュ済みの場合にだけキャッシュを使うため、片方しか解決していない結果や、一時的な失敗で片方が欠けた結果を完全な一覧として返しません。

ネームサーバー IP のキャッシュは、レコード TTL と `NAMESERVER_IP_CACHE_TTL`（既定 5 分）の小さい方を使います。解決に失敗した名前の記録も同じキャッシュに種別ごとに持ち、`NAMESERVER_NEGATIVE_CACHE_TTL`（既定 5 秒）だけ保持します。そのため、`resolveServerIPs` での失敗は直後の `resolveHostnameIPv4Self` / `resolveHostnameIPv6Self` でも再解決せずに使われ、権威応答で不在が確定した種別（例: A レコードなし）も種別単独の解決で再利用されます。失敗の記録は確定した結果ではないため、完全なアドレス一覧の一部としては扱いません。上限や中断、送信予算で打ち切られた失敗は記録しません。キャッシュと並行解決の共有範囲は、glue 方針や `knownAddresses`、差し替えた解決関数、DNS ポートなどに応じて分離されます。

`dependencies.queryDirectlyUDP` などの関数を差し替えた場合、キャッシュは関数の同一性ごとに分かれます。呼び出しのたびに作り直すラッパー関数を渡すと、毎回別のキャッシュになり共有されません。同じ通信経路を包むラッパーでキャッシュを共有するには、`dependencies.cacheScope` に空でない文字列を指定してください。同じ `cacheScope` の呼び出しは、差し替えた関数が別のオブジェクトでもネームサーバー IP キャッシュと並行解決を共有します（`knownAddresses`、宛先ポリシー、ポート、ルートサーバー指定による分離は維持します）。応答内容が異なる関数に同じ `cacheScope` を付けないでください。

```js
const addresses = await resolveServerIPs('ns.example.com', {
  queryDirectlyUDP: (...args) => queryDirectlyUDP(...args), // 呼び出しごとに作るラッパー
  cacheScope: 'my-app'
});
```

`DNS_CACHE_TTL`、`getCacheEntry`、`setCacheEntry` は DNS 応答キャッシュ用の定数・関数です。ネームサーバー IP キャッシュを扱う `getCachedNameserverIPs` / `cacheNameserverIPs` も利用できます。

## 解決回数の上限

NXNS 型の増幅や過剰なリソース消費を抑える上限があります。`dependencies.resolutionLimits` で変更できます。

| 項目 | 既定値 | 説明 |
|---|---:|---|
| `maxQueriesPerResolution` | 100 | 入れ子のネームサーバー解決を含む、1 回の解決での問い合わせ関数呼び出し数。キャッシュ利用も数え、内部再送は別途数えません。 |
| `maxGluelessNsPerReferral` | 5 | 1 つの referral で自己解決を試す、glue のない NS 名の数。 |
| `maxCandidatesPerReferral` | 20 | 1 つの referral で試す、アドレス付き候補の数。 |
| `maxNsResolutionDepth` | 5 | glue のない NS 名を入れ子で解決する深さ。 |
| `maxReferralDepth` | 16 | 1 つの名前についてルートからたどる referral の段数。CNAME をたどるたびに数え直します。 |
| `maxCnameChain` | 8 | 1 回の解決でたどる CNAME の段数。 |

```js
const addresses = await resolveRecordFromRoot('example.com', 'A', cache, {
  resolutionLimits: { maxQueriesPerResolution: 50 }
});
```

この既存の探索量制限は維持しています。実際の送信回数を制限する `queryBudget` とは別の上限です。

問い合わせ応答キャッシュとネームサーバー IP キャッシュには、それぞれエントリ数の上限（既定 10,000 件。応答キャッシュは `createDnsResponseCache` で変更可能）があり、上限を超えると古いエントリから削除します。TCP 応答の受信量にも上限があります。

## セキュリティ上の注意

- トランザクション ID と UDP 送信元ポートは `crypto.randomInt` で生成します。UDP では送信元アドレス・ポート、トランザクション ID、QR ビット、質問内容を検証します。
- DNS 0x20 により UDP の質問名の大文字・小文字をランダム化します。大文字・小文字を保持しないサーバーには、該当する応答を検出した場合に限り、タイムアウト後に 0x20 を無効にして 1 回再試行します。結果には `caseRandomizationFallback: true` が付きます。
- 同一 UDP 問い合わせをまとめることで、並行送信によって偽装応答が当たる機会が増えることを抑えます。呼び出し元ごとの `AbortSignal` は個別に扱い、すべての呼び出し元が中断した場合に共有問い合わせを中断します。
- 不正な transaction ID や質問内容を持つ応答は無視します。質問セクションが省略された応答を受け入れるのは、ID が一致する FORMERR の場合だけです。
- `strict` では委任に関係しない out-of-bailiwick glue を候補にしません。受け入れた referral の glue は解決候補として使いますが、ネームサーバー IP キャッシュへ独立した解決結果として登録するわけではありません。
- 上向き・横向きの referral は受け入れず、次の候補サーバーを試します。
- AA ビット付きでも `NOERROR` / `NXDOMAIN` 以外の応答（`REFUSED`、`SERVFAIL` など）は不在の確定として扱わず、次の候補サーバーを試します。

このライブラリは DNSSEC 検証を行いません。ランダム化や応答検証は偽装の難易度を上げますが、応答の真正性を暗号学的に確認するには、呼び出し側で DNSSEC 検証が必要です。`retryWithoutEdns: true` が付いた応答は EDNS / DO なしで再取得したものです。DNSSEC 検証を行う呼び出し側は、偽装された FORMERR によるダウングレードの可能性を考慮し、署名の欠如を単なる insecure として扱わないでください。

## スコープ外

次の処理は呼び出し側アプリケーションの責務です。

- ゾーン頂点の探索（`getZoneApex`）やアプリケーション固有の委任チェーン追跡
- DNSSEC 署名検証（RRSIG、DNSKEY、NSEC / NSEC3 など）
- 入力値の検証やレート制限
