package native_test

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeX509StoreTLSCache(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	rootKey := x509TestECDSAKey(t)
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cache root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root, pem := x509TestSign(t, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	otherKey := x509TestECDSAKey(t)
	_, otherPEM := x509TestSign(t, rootTemplate, rootTemplate, &otherKey.PublicKey, otherKey)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leaf, _ := x509TestSign(t, leafTemplate, root, &otherKey.PublicKey, rootKey)
	u24 := func(n int) []byte { return []byte{byte(n >> 16), byte(n >> 8), byte(n)} }
	wire := func(tls13 bool) []byte {
		entry := append(u24(len(leaf.Raw)), leaf.Raw...)
		if tls13 {
			entry = append(entry, 0, 0)
		}
		body := append(u24(len(entry)), entry...)
		if tls13 {
			body = append([]byte{0}, body...)
		}
		return append(append([]byte{11}, u24(len(body))...), body...)
	}
	const src = `
private func reject(JossX509Store $store, JossBytes $cert, string $host): void {
    try {
        $store->verifyTLS($cert, $host, 443, 13)
    } catch ($error) {
        return
    }
    throw "accepted untrusted peer"
}
private func warm(JossX509Store $store, JossBytes $cert): int {
    JossX509Peer $peer = $store->verifyTLS($cert, "localhost", 443, 13)
    return $peer->identity->verifiedAt
}
var $first = async { return JossX509Store::poolMutex() }
var $second = async { return JossX509Store::poolMutex() }
int $a = intval(await($first))
int $b = intval(await($second))
guard ($a != 0 && $a == $b && $b == JossX509Store::poolMutex() && JossX509Store::registryMutex() != $a) : {
    throw "inconsistent TLS locks"
}
JossX509Store $trust = new JossX509Store()
JossX509Store $other = new JossX509Store()
string $pem = file_get_contents("ca.pem")
guard ($trust->addPEMBundle($pem) == 1 && $other->addPEMBundle(file_get_contents("other.pem")) == 1) : {
    throw "invalid fixtures"
}
JossBytes $cert = JossOS::readFileBytes("tls13.bin", 65536)
JossBytes $cert12 = JossOS::readFileBytes("tls12.bin", 65536)
float $start = microtime(true)
JossX509Peer $peer = $trust->verifyTLS($cert, "localhost", 443, 13)
float $end = microtime(true)
JossTLSIdentity $id = $peer->identity
int $at = $id->verifiedAt
string $origin = $trust->tlsOrigin("LOCALHOST.", 443)
guard ($id->expiresAt == $at + 300 && JossX509Store::usable($id, $origin, $at) && !JossX509Store::usable($id, $origin, $at - 1) && !JossX509Store::usable($id, $origin, $id->expiresAt)) : {
    throw "invalid cache validity window"
}
JossTLSIdentity $stale = new JossTLSIdentity($origin, $at, $at + 300, $id->verifiedNS - 300000000000)
guard (!JossX509Store::usable($stale, $origin, $at)) : { throw "wall clock extended lifetime" }
JossX509Store $short = new JossX509Store()
guard ($short->addPEMBundle(file_get_contents("short.pem")) == 1) : { throw "missing short-lived root" }
JossX509Peer $limited = $short->verifyTLS($cert, "localhost", 443, 13)
int $deadline = intval(file_get_contents("deadline"))
guard ($limited->identity->expiresAt == $deadline && !JossX509Store::usable($limited->identity, $limited->identity->origin, $deadline)) : {
    throw "trusted certificate expired before the cache entry"
}
guard (!JossX509Store::usable($id, $other->tlsOrigin("localhost", 443), $at) && !JossX509Store::usable($id, $trust->tlsOrigin("localhost", 444), $at)) : {
    throw "incorrect origin or trust policy"
}
reject($other, $cert, "localhost")
reject($trust, $cert, "wrong.example")
int $last = $cert->len() - 3
int $original = $cert->readU8($last)
$cert->writeAt($last, __joss_bit_xor($original, 1))
reject($trust, $cert, "localhost")
$cert->writeAt($last, $original)
usleep(1100000)
float $again = microtime(true)
int $i = 0
while ($i < 8) {
    guard (warm($trust, $cert) == $at) : { throw "hit refreshed verification time" }
    $i++
}
float $done = microtime(true)
print("cold_seconds=" . strval($end - $start))
print("eight_hits_seconds=" . strval($done - $again))
var $one = async { return warm($trust, $cert) }
var $two = async { return warm($trust, $cert) }
int $hit1 = intval(await($one))
int $hit2 = intval(await($two))
guard ($hit1 == $at && $hit2 == $at) : { throw "concurrent verification failed" }
JossX509Peer $otherPort = $trust->verifyTLS($cert, "localhost", 444, 13)
JossX509Peer $otherVersion = $trust->verifyTLS($cert12, "localhost", 443, 12)
guard ($otherPort->identity->verifiedAt > $at && $otherVersion->identity->verifiedAt > $at) : { throw "incorrect cache partition" }
$i = 0
while ($i < 32) {
    $trust->verifyTLS($cert, "localhost", 1000 + $i, 13)
    $i++
}
guard (warm($trust, $cert) > $at) : { throw "unbounded verification cache" }
guard ($trust->addPEMBundle($pem) == 1 && !JossX509Store::usable($id, $trust->tlsOrigin("localhost", 443), $at)) : { throw "trust change did not invalidate identity" }
guard (__joss_memory_check_integrity()) : { throw "heap integrity failed" }
print("TLS_CACHE_OK")
`
	for file, data := range map[string][]byte{"main.joss": []byte(src), "ca.pem": pem, "other.pem": otherPEM, "tls12.bin": wire(false), "tls13.bin": wire(true)} {
		if err := os.WriteFile(filepath.Join(dir, file), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "main.joss")
	bin, log, err := wbBuildWithCLI(t, dir, path, "tls_verification_cache", "native")
	if err != nil {
		t.Fatalf("build: %v\n%s", err, log)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, cmd := range []*exec.Cmd{exec.CommandContext(ctx, wbBuildJossCLI(t), "run", path), exec.CommandContext(ctx, bin)} {
		// Issue this anchor after compilation so the test observes its real
		// notAfter within the 300-second window even on a slow builder.
		short := *rootTemplate
		short.NotAfter = time.Now().UTC().Truncate(time.Second).Add(240 * time.Second)
		_, shortPEM := x509TestSign(t, &short, &short, &rootKey.PublicKey, rootKey)
		if err := os.WriteFile(filepath.Join(dir, "short.pem"), shortPEM, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "deadline"), []byte(big.NewInt(short.NotAfter.Unix()+1).String()), 0600); err != nil {
			t.Fatal(err)
		}
		cmd.Dir = dir
		cmd.Env = x509CleanBundleEnv()
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.HasSuffix(strings.TrimSpace(string(out)), "TLS_CACHE_OK") {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
		t.Logf("%s\n%s", cmd, out)
	}
}
