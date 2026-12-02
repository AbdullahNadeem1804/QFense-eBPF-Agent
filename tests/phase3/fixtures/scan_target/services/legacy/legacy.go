package legacy

import "crypto/rsa"

func GenerateLegacyKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(nil, 2048)
}
