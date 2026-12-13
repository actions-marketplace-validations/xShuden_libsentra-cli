package cli

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	credEnvelopeVersion     = 3
	legacyV2EnvelopeVersion = 2
	kdfIterations           = 600000
	legacyV2KDFIterations   = 100000
	credSaltSize            = 16
	credMasterKeySize       = 32
)

type credentialsFile struct {
	APIKey    string `json:"api_key,omitempty"`
	APIURL    string `json:"api_url,omitempty"`
	Email     string `json:"email,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type credentialsEnvelope struct {
	Version   int    `json:"version"`
	Salt      string `json:"salt,omitempty"`
	Nonce     string `json:"nonce,omitempty"`
	EncAPIKey string `json:"enc_api_key,omitempty"`
	APIKey    string `json:"api_key,omitempty"` // legacy read fallback only
	APIURL    string `json:"api_url,omitempty"`
	Email     string `json:"email,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

func credentialsDir() (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfgDir, "libsentra"), nil
}

func credentialsPath() (string, error) {
	dir, err := credentialsDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "credentials.json"), nil
}

func localKeyPath(dir string) string {
	return filepath.Join(dir, ".key")
}

func ensureNotSymlinkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errors.New("refusing symlink or non-directory credentials path")
	}
	return nil
}

func readRegularFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("refusing symlink or non-regular credential file")
	}
	return os.ReadFile(path)
}

func loadOrCreateMasterKey(dir string) ([]byte, error) {
	if err := ensureNotSymlinkDir(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	kp := localKeyPath(dir)
	raw, err := readRegularFile(kp)
	if err == nil {
		key, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if decErr == nil && len(key) == credMasterKeySize {
			return key, nil
		}
		return nil, errors.New("stored local key file is corrupt")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	master := make([]byte, credMasterKeySize)
	if _, err := io.ReadFull(rand.Reader, master); err != nil {
		return nil, err
	}
	encoded := []byte(base64.StdEncoding.EncodeToString(master) + "\n")
	if err := writeFileAtomic(kp, encoded, 0o600); err != nil {
		return nil, err
	}
	return master, nil
}

func credAAD(apiURL string) []byte {
	return []byte("libsentra-cli-creds-v3:" + strings.TrimSpace(apiURL))
}

func deriveAESKey(master, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, string(master), salt, kdfIterations, credMasterKeySize)
}

func deriveAESKeyLegacyV2(master, salt []byte) []byte {
	h := sha256.New()
	h.Write(master)
	h.Write(salt)
	cur := h.Sum(nil)
	for i := 1; i < legacyV2KDFIterations; i++ {
		next := sha256.New()
		next.Write(cur)
		next.Write(salt)
		cur = next.Sum(nil)
	}
	return cur
}

func encryptSecret(master []byte, plaintext string, aad []byte) (saltB64, nonceB64, ctB64 string, err error) {
	salt := make([]byte, credSaltSize)
	if _, err = io.ReadFull(rand.Reader, salt); err != nil {
		return "", "", "", err
	}
	aesKey, err := deriveAESKey(master, salt)
	if err != nil {
		return "", "", "", err
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", "", "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", "", "", err
	}
	ct := gcm.Seal(nil, nonce, []byte(plaintext), aad)
	return base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(nonce),
		base64.StdEncoding.EncodeToString(ct),
		nil
}

func openGCM(aesKey []byte, nonceB64, ctB64 string, aad []byte) (string, error) {
	nonce, err := base64.StdEncoding.DecodeString(strings.TrimSpace(nonceB64))
	if err != nil {
		return "", errors.New("invalid credential nonce")
	}
	ct, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ctB64))
	if err != nil {
		return "", errors.New("invalid credential ciphertext")
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(nonce) != gcm.NonceSize() {
		return "", errors.New("unexpected credential nonce size")
	}
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return "", fmt.Errorf("decrypt credentials: %w", err)
	}
	return string(plain), nil
}

func decryptSecret(master []byte, saltB64, nonceB64, ctB64 string, aad []byte) (string, error) {
	salt, err := base64.StdEncoding.DecodeString(strings.TrimSpace(saltB64))
	if err != nil || len(salt) != credSaltSize {
		return "", errors.New("invalid credential salt")
	}
	aesKey, err := deriveAESKey(master, salt)
	if err != nil {
		return "", err
	}
	return openGCM(aesKey, nonceB64, ctB64, aad)
}

func decryptLegacyV2Secret(master []byte, saltB64, nonceB64, ctB64 string) (string, error) {
	salt, err := base64.StdEncoding.DecodeString(strings.TrimSpace(saltB64))
	if err != nil || len(salt) != credSaltSize {
		return "", errors.New("invalid credential salt")
	}
	aesKey := deriveAESKeyLegacyV2(master, salt)
	return openGCM(aesKey, nonceB64, ctB64, nil)
}

func loadCredentials() (credentialsFile, bool, error) {
	dir, err := credentialsDir()
	if err != nil {
		return credentialsFile{}, false, err
	}
	if err := ensureNotSymlinkDir(dir); err != nil {
		return credentialsFile{}, false, err
	}
	p := filepath.Join(dir, "credentials.json")
	raw, err := readRegularFile(p)
	if err != nil {
		return credentialsFile{}, false, err
	}
	var env credentialsEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return credentialsFile{}, false, fmt.Errorf("invalid credentials JSON: %w", err)
	}
	if env.Version == 0 && strings.TrimSpace(env.APIKey) != "" {
		creds := credentialsFile{
			APIKey:    strings.TrimSpace(env.APIKey),
			APIURL:    env.APIURL,
			Email:     env.Email,
			UpdatedAt: env.UpdatedAt,
		}
		if _, migErr := saveCredentials(creds); migErr == nil {
			return creds, false, nil
		}
		return creds, true, nil
	}
	if (env.Version != credEnvelopeVersion && env.Version != legacyV2EnvelopeVersion) || strings.TrimSpace(env.EncAPIKey) == "" {
		return credentialsFile{}, false, errors.New("unsupported or empty credentials envelope")
	}
	masterRaw, err := readRegularFile(localKeyPath(dir))
	if err != nil {
		return credentialsFile{}, false, fmt.Errorf("missing local credential key: %w", err)
	}
	master, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(masterRaw)))
	if err != nil || len(master) != credMasterKeySize {
		return credentialsFile{}, false, errors.New("invalid local credential key")
	}
	var apiKey string
	if env.Version == legacyV2EnvelopeVersion {
		apiKey, err = decryptLegacyV2Secret(master, env.Salt, env.Nonce, env.EncAPIKey)
	} else {
		apiKey, err = decryptSecret(master, env.Salt, env.Nonce, env.EncAPIKey, credAAD(env.APIURL))
	}
	if err != nil {
		return credentialsFile{}, false, err
	}
	creds := credentialsFile{
		APIKey:    apiKey,
		APIURL:    env.APIURL,
		Email:     env.Email,
		UpdatedAt: env.UpdatedAt,
	}
	if env.Version == legacyV2EnvelopeVersion {
		_, _ = saveCredentials(creds)
	}
	return creds, false, nil
}

func saveCredentials(c credentialsFile) (string, error) {
	dir, err := credentialsDir()
	if err != nil {
		return "", err
	}
	master, err := loadOrCreateMasterKey(dir)
	if err != nil {
		return "", err
	}
	saltB64, nonceB64, ctB64, err := encryptSecret(master, c.APIKey, credAAD(c.APIURL))
	if err != nil {
		return "", err
	}
	env := credentialsEnvelope{
		Version:   credEnvelopeVersion,
		Salt:      saltB64,
		Nonce:     nonceB64,
		EncAPIKey: ctB64,
		APIURL:    c.APIURL,
		Email:     c.Email,
		UpdatedAt: c.UpdatedAt,
	}
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, "credentials.json")
	if err := writeFileAtomic(p, append(raw, '\n'), 0o600); err != nil {
		return "", err
	}
	return p, nil
}
