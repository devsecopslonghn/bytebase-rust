// Generate a disposable CA and a loopback-only server certificate for PostgreSQL.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func save(name, kind string, b []byte) {
	check(os.WriteFile(filepath.Join(os.Args[1], name), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}), 0600))
}
func main() {
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Disposable Bytebase PG fixture"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	check(err)
	save("ca.pem", "CERTIFICATE", der)
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	server := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "PostgreSQL fixture"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	server.DNSNames = os.Args[2:]
	der, err = x509.CreateCertificate(rand.Reader, server, ca, &serverKey.PublicKey, caKey)
	check(err)
	save("server.crt", "CERTIFICATE", der)
	key, err := x509.MarshalPKCS8PrivateKey(serverKey)
	check(err)
	save("server.key", "PRIVATE KEY", key)

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	client := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "preview"},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:    x509.KeyUsageDigitalSignature,
	}
	der, err = x509.CreateCertificate(rand.Reader, client, ca, &clientKey.PublicKey, caKey)
	check(err)
	save("client.crt", "CERTIFICATE", der)
	key, err = x509.MarshalPKCS8PrivateKey(clientKey)
	check(err)
	save("client.key", "PRIVATE KEY", key)
}
