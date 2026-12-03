module example.com/acme/goapp

go 1.23.4

toolchain go1.24.1

require (
	filippo.io/age v1.2.1
	filippo.io/edwards25519 v1.1.0 // indirect
	github.com/cloudflare/circl v1.6.1
	github.com/consensys/gnark-crypto v0.14.0
	github.com/golang-jwt/jwt/v5 v5.2.1
	golang.org/x/crypto v0.0.0-20240112151632-abcdef123456
	golang.org/x/text v0.14.0
)

require github.com/supranational/blst v0.3.13

replace golang.org/x/crypto => ../crypto
