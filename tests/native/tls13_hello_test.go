package native_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDifferential_TLS13Hello(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tls13_hello.joss")
	const source = `
array<int> $random = []
array<int> $share = []
int $i = 0
while ($i < 32) {
    $random[] = 30 + $i
    $share[] = 70 + $i
    $i++
}
array<int> $session = [44, 55, 66]
JossBytes $client = JossTLS13Hello::client("db.example", $random, $session, $share)
guard ($client->readU8(0) == 1 && $client->readU16BE(2) == $client->len() - 4 && $client->readU16BE(4) == 771) : {
    throw "Invalid ClientHello handshake header"
}
guard ($client->readU8(38) == 3 && $client->readU8(39) == 44 && $client->readU8(41) == 66 && $client->readU16BE(42) == 6) : {
    throw "Invalid ClientHello compatibility fields"
}
JossCryptoHardware $hardware = new JossCryptoHardware()
bool $acceleratedGCM = $hardware->hasAES() && $hardware->hasCLMUL()
guard (($acceleratedGCM && $client->readU16BE(44) == 4865 && $client->readU16BE(46) == 4866 && $client->readU16BE(48) == 4867) || (!$acceleratedGCM && $client->readU16BE(44) == 4867 && $client->readU16BE(46) == 4865 && $client->readU16BE(48) == 4866)) : {
    throw "TLS 1.3 cipher preference does not match hardware capabilities"
}
JossBytes $dual = JossTLS13Hello::client("db.example", $random, $session, $share, [], 0, false, null, true)
guard ($dual->readU16BE(42) == 14 && (($acceleratedGCM && $dual->readU16BE(44) == 4865 && $dual->readU16BE(46) == 4866 && $dual->readU16BE(48) == 4867) || (!$acceleratedGCM && $dual->readU16BE(44) == 4867 && $dual->readU16BE(46) == 4865 && $dual->readU16BE(48) == 4866))) : {
    throw "TLS 1.2 offer changed TLS 1.3 cipher preference"
}
guard ($dual->readU16BE(50) == 49199 && $dual->readU16BE(52) == 49195 && $dual->readU16BE(54) == 52392 && $dual->readU16BE(56) == 52393) : {
    throw "TLS 1.2 cipher suffix was not preserved"
}
guard ($client->readU16BE(52) == $client->len() - 54 && $client->readU16BE(54) == 0 && $client->readU16BE(56) == 15 && $client->readU16BE(61) == 10 && $client->readU8(63) == 100) : {
    throw "Invalid ClientHello SNI extension"
}
guard ($client->readU16BE($client->len() - 42) == 51 && $client->readU8($client->len() - 32) == 70 && $client->readU8($client->len() - 1) == 101) : {
    throw "Invalid ClientHello X25519 extension"
}
JossBytes $server = new JossBytes()
foreach ([2, 0, 0, 89, 3, 3] as $byte) {
    $server->writeU8($byte)
}
foreach ($random as $byte) {
    $server->writeU8($byte)
}
foreach ([3, 44, 55, 66, 19, 3, 0, 0, 46, 0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 29, 0, 32] as $byte) {
    $server->writeU8($byte)
}
foreach ($share as $byte) {
    $server->writeU8($byte)
}
array<int> $got = JossTLS13Hello::serverKeyShare($server, $session)
$i = 0
while ($i < 32) {
    guard ($got[$i] == $share[$i]) : {
        throw "Invalid ServerHello X25519 key share"
    }
    $i++
}
JossTLS13ServerHello $chachaHello = JossTLS13Hello::serverHello($server, $session, false)
guard ($chachaHello->cipher == 4867 && $chachaHello->group == 29) : {
    throw "Invalid ServerHello ChaCha20 negotiation"
}
$server->writeAt(43, 1)
JossTLS13ServerHello $aesHello = JossTLS13Hello::serverHello($server, $session, false)
guard ($aesHello->cipher == 4865 && $aesHello->group == 29) : {
    throw "Invalid ServerHello AES-128-GCM negotiation"
}
$server->writeAt(43, 2)
JossTLS13ServerHello $aes256 = JossTLS13Hello::serverHello($server, $session, false, 4866)
guard ($aes256->cipher == 4866 && $aes256->group == 29) : {
    throw "Invalid ServerHello AES-256-GCM negotiation"
}
bool $unoffered = false
try {
    JossTLS13Hello::serverHello($server, $session, false, 4865)
} catch ($error) {
    $unoffered = strval($error) == "TLS ServerHello selected an unsupported cipher or compression"
}
guard ($unoffered) : {
    throw "ServerHello selected a cipher suite absent from ClientHello"
}
$server->writeAt(43, 3)
$server->writeAt(52, 3)
bool $rejected = false
try {
    JossTLS13Hello::serverKeyShare($server, $session)
} catch ($error) {
    $rejected = strval($error) == "Invalid TLS ServerHello supported version"
}
guard ($rejected) : {
    throw "ServerHello allowed a TLS downgrade"
}
$server->writeAt(52, 4)
$server->writeAt(3, 95)
$server->writeAt(46, 52)
foreach ([0, 41, 0, 2, 0, 0] as $byte) {
    $server->writeU8($byte)
}
$rejected = false
try {
    JossTLS13Hello::serverHello($server, $session, false)
} catch ($error) {
    $rejected = strval($error) == "Invalid TLS PSK selection"
}
guard ($rejected) : {
    throw "ServerHello selected an unsolicited PSK"
}
$server->writeAt($server->len() - 1, 1)
$rejected = false
try {
    JossTLS13Hello::serverHello($server, $session, false, 0, true)
} catch ($error) {
    $rejected = strval($error) == "Invalid TLS PSK selection"
}
guard ($rejected) : {
    throw "ServerHello selected an unknown PSK index"
}
JossBytes $cookieOnly = new JossBytes()
foreach ([2, 0, 0, 54, 3, 3] as $byte) { $cookieOnly->writeU8($byte) }
foreach ([207, 33, 173, 116, 229, 154, 97, 17, 190, 29, 140, 2, 30, 101, 184, 145, 194, 162, 17, 22, 122, 187, 140, 94, 7, 158, 9, 226, 200, 168, 51, 156] as $byte) { $cookieOnly->writeU8($byte) }
foreach ([0, 19, 3, 0, 0, 14, 0, 43, 0, 2, 3, 4, 0, 44, 0, 4, 0, 2, 9, 8] as $byte) { $cookieOnly->writeU8($byte) }
JossTLS13HelloRetry $cookieRetry = JossTLS13Hello::helloRetry($cookieOnly, [], 0)
guard ($cookieRetry->group == 29 && !$cookieRetry->explicitKey && count($cookieRetry->cookie) == 2) : { throw "Cookie-only HRR was not accepted" }
JossBytes $ticketMessage = new JossBytes()
foreach ([4, 0, 0, 14, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0] as $byte) {
    $ticketMessage->writeU8($byte)
}
JossTLSIdentity $peer = new JossTLSIdentity("db.example", 0, 0, 0)
JossTLS13Ticket $ticket = new JossTLS13Ticket($peer, $random, $ticketMessage, 15, 1)
JossBytes $resumed = JossTLS13Hello::client("db.example", $random, [], $share, [], 0, true, $ticket, false, $cookieRetry->cookie, $cookieOnly->data, 29)
// One ticket byte, four age bytes and a 32-byte binder make a 44-byte PSK payload.
int $psk = $resumed->len() - 48
guard ($resumed->readU16BE($psk - 8) == 44 && $resumed->readU16BE($psk - 6) == 4 && $resumed->readU16BE($psk - 4) == 2 && $resumed->readU16BE($psk - 2) == 2312) : {
    throw "HRR cookie did not survive PSK binding"
}
guard ($resumed->readU16BE($psk) == 41 && $resumed->readU16BE($psk + 2) == 44 && $resumed->readU16BE($psk + 13) == 33 && $resumed->readU8($psk + 15) == 32) : {
    throw "PSK must be the last ClientHello extension"
}
JossBytes $emptyCookie = $cookieOnly->slice(0, 56)
$emptyCookie->writeAt(3, 52)
$emptyCookie->writeAt(43, 12)
$emptyCookie->writeAt(53, 2)
$emptyCookie->writeAt(55, 0)
$rejected = false
try {
    JossTLS13Hello::helloRetry($emptyCookie, [], 0)
} catch ($error) {
    $rejected = strval($error) == "Invalid TLS HelloRetryRequest cookie length"
}
guard ($rejected) : { throw "Empty HRR cookie was accepted" }
$emptyCookie->writeAt(51, 51)
$emptyCookie->writeAt(55, 29)
$rejected = false
try {
    JossTLS13Hello::helloRetry($emptyCookie, [], 0)
} catch ($error) {
    $rejected = strval($error) == "TLS HelloRetryRequest did not request a new key share"
}
guard ($rejected) : { throw "HRR repeated the initial key share" }
print("TLS_HELLO_OK")
`
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	bin, output, err := wbBuildWithCLI(t, dir, path, "tls13_hello", "native")
	if err != nil {
		t.Fatalf("build TLS13Hello: %v\n%s", err, output)
	}
	run := exec.Command(wbBuildJossCLI(t), "run", path)
	run.Dir = dir
	got, err := run.CombinedOutput()
	if err != nil || wbNormalizeOutput(string(got)) != "TLS_HELLO_OK" {
		t.Fatalf("JIT TLS13Hello: %v\n%s", err, got)
	}
	gotAOT, exit, err := wbRunBinary(t, bin, dir, nil)
	if err != nil || exit != 0 || gotAOT != "TLS_HELLO_OK" {
		t.Fatalf("AOT TLS13Hello: exit %d (%v)\n%s", exit, err, gotAOT)
	}
}
