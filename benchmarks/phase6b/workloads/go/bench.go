// Real Go crypto/tls workload for the Phase 4 Go adapter.
//
// It exercises the exact functions the adapter resolves from the executable:
// crypto/ecdsa.GenerateKey, crypto/rsa.GenerateKey,
// crypto/ed25519.GenerateKey, crypto/ecdh.(*nistCurve).GenerateKey and
// crypto/ecdh.(*x25519Curve).GenerateKey. The TLS handshake adds ephemeral
// X25519 key generation through crypto/tls, without calling libcrypto.so.
//
// QFENSE_START_DELAY_MS delays the first operation so the agent can attach to
// the running executable before events are produced.
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
)

func genKeys() error {
	if _, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return err
	}
	if _, err := rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return err
	}
	if _, _, err := ed25519.GenerateKey(rand.Reader); err != nil {
		return err
	}
	for _, c := range []ecdh.Curve{ecdh.P256(), ecdh.X25519()} {
		if _, err := c.GenerateKey(rand.Reader); err != nil {
			return err
		}
	}
	return nil
}

func makeCert(key *ecdsa.PrivateKey) (tls.Certificate, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "qfense-go-poc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}

func tlsRound(ln net.Listener) error {
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		buf := make([]byte, 1)
		_, err = io.ReadFull(conn, buf)
		done <- err
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return err
	}
	if _, err := conn.Write([]byte("x")); err != nil {
		return err
	}
	conn.Close()
	return <-done
}

func main() {
	if hold, err := strconv.Atoi(os.Getenv("QFENSE_HOLD_MS")); err == nil && hold > 0 {
		time.Sleep(time.Duration(hold) * time.Millisecond)
		return
	}

	// Delay before any cryptography so the agent can attach to this exact
	// executable. The measured interval starts after the delay.
	if delay, err := strconv.Atoi(os.Getenv("QFENSE_START_DELAY_MS")); err == nil && delay > 0 {
		time.Sleep(time.Duration(delay) * time.Millisecond)
	}
	var before, after syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &before)
	started := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tls keygen:", err)
		os.Exit(1)
	}
	skipTLS := os.Getenv("QFENSE_SKIP_TLS") == "1"
	var ln net.Listener
	if !skipTLS {
		cert, err := makeCert(key)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cert:", err)
			os.Exit(1)
		}
		ln, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
		if err != nil {
			fmt.Fprintln(os.Stderr, "listen:", err)
			os.Exit(1)
		}
		defer ln.Close()
	}

	rounds := 1
	if len(os.Args) > 1 {
		fmt.Sscanf(os.Args[1], "%d", &rounds)
	}
	for i := 0; i < rounds; i++ {
		if err := genKeys(); err != nil {
			fmt.Fprintln(os.Stderr, "keygen:", err)
			os.Exit(1)
		}
		if !skipTLS {
			if err := tlsRound(ln); err != nil {
				fmt.Fprintln(os.Stderr, "tls:", err)
				os.Exit(1)
			}
		}
	}
	elapsed := time.Since(started).Nanoseconds()
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &after)
	user := float64(after.Utime.Sec-before.Utime.Sec) +
		float64(after.Utime.Usec-before.Utime.Usec)/1e6
	sys := float64(after.Stime.Sec-before.Stime.Sec) +
		float64(after.Stime.Usec-before.Stime.Usec)/1e6
	fmt.Printf("{\"label\":\"go\",\"rounds\":%d,\"elapsed_ns\":%d,"+
		"\"cpu_user_s\":%.6f,\"cpu_sys_s\":%.6f,\"maxrss_kb\":%d}\n",
		rounds, elapsed, user, sys, after.Maxrss)
}
