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
guard ($client->readU8(38) == 3 && $client->readU8(39) == 44 && $client->readU8(41) == 66 && $client->readU16BE(42) == 6 && $client->readU16BE(44) == 4867 && $client->readU16BE(46) == 4865 && $client->readU16BE(48) == 4866) : {
    throw "Invalid ClientHello compatibility fields"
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
