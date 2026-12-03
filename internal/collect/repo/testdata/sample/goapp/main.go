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

	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/golang-jwt/jwt/v5"
)

var _ = bls.ID

func keys() {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, _, _ = ed25519.GenerateKey(rand.Reader)
	xk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	_, _, _ = rk, ek, xk
	_, _ = x509.CreateCertificate(rand.Reader, nil, nil, nil, nil)
}

func server() *tls.Config {
	return &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256},
		MaxVersion:       tls.VersionTLS12,
	}
}

func token(claims jwt.MapClaims) *jwt.Token {
	return jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
}
