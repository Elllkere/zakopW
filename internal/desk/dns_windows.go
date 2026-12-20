package desk

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

var errVault = errors.New("Не удалось открыть личные настройки DNS в этом профиле Windows.")

func SealDNS(settings policy.DNSSettings) ([]byte, error) {
	data, err := json.Marshal(settings)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return profiles.ProtectDNS(data, true)
}

// A DoH path can contain a personal identifier. Protect the entire DNS
// selection together with the list, inside the atomic rules.json update.
func ReadRouting(path string) (policy.Config, error) {
	var file struct {
		policy.Config
		Protected []byte `json:"dns_protected"`
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return policy.Config{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&file) != nil || dec.Decode(new(any)) != io.EOF {
		return policy.Config{}, errors.New("Не удалось прочитать правила. Проверьте rules.json.")
	}
	if file.Protected != nil {
		if !file.DNS.Equal(policy.DNSSettings{}) {
			return policy.Config{}, errVault
		}
		plain, err := profiles.ProtectDNS(file.Protected, false)
		if err != nil {
			return policy.Config{}, errVault
		}
		defer clear(plain)
		if json.Unmarshal(plain, &file.DNS) != nil {
			return policy.Config{}, errVault
		}
	}
	return file.Config, file.DNS.Validate()
}
