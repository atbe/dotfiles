package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/term"
)

const (
	armorBegin = "-----BEGIN DOTFILES ENCRYPTED FILE-----"
	armorEnd   = "-----END DOTFILES ENCRYPTED FILE-----"
	armorAAD   = "dotfiles-enc-v1"

	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 4
	argonKeyLen  = 32

	saltLen  = 16
	nonceLen = 12
)

var (
	ErrEmptyPassword = errors.New("password cannot be empty")
	ErrInvalidFormat = errors.New("invalid encrypted file format")
	ErrWrongPassword = errors.New("decryption failed (wrong password or corrupted file)")
)

func deriveKey(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Encrypt encrypts plaintext with password using Argon2id + AES-256-GCM
// and returns an ASCII-armored payload suitable for committing to git.
func Encrypt(plaintext, password []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, ErrEmptyPassword
	}

	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	nonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	key := deriveKey(password, salt)
	defer zeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, []byte(armorAAD))

	raw := make([]byte, 0, saltLen+nonceLen+len(ciphertext))
	raw = append(raw, salt...)
	raw = append(raw, nonce...)
	raw = append(raw, ciphertext...)

	encoded := base64.StdEncoding.EncodeToString(raw)

	var out bytes.Buffer
	out.WriteString(armorBegin + "\n")
	out.WriteString("Version: 1\n")
	out.WriteString("KDF: argon2id\n")
	out.WriteString("Cipher: aes-256-gcm\n\n")
	for i := 0; i < len(encoded); i += 76 {
		end := i + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		out.WriteString(encoded[i:end])
		out.WriteByte('\n')
	}
	out.WriteString(armorEnd + "\n")
	return out.Bytes(), nil
}

// Decrypt decrypts an ASCII-armored payload produced by Encrypt.
func Decrypt(armored, password []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, ErrEmptyPassword
	}

	lines := strings.Split(strings.ReplaceAll(string(armored), "\r\n", "\n"), "\n")
	var inBody, sawBegin, sawEnd bool
	var b64 strings.Builder

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if !sawBegin {
			if line == "" {
				continue
			}
			if line == armorBegin {
				sawBegin = true
				continue
			}
			return nil, ErrInvalidFormat
		}
		if line == armorEnd {
			sawEnd = true
			break
		}
		if !inBody {
			if line == "" {
				inBody = true
				continue
			}
			// Header line (e.g. Version: 1)
			if strings.HasPrefix(line, "Version:") {
				v := strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
				if v != "1" {
					return nil, fmt.Errorf("%w: unsupported version %q", ErrInvalidFormat, v)
				}
			}
			continue
		}
		if line != "" {
			b64.WriteString(line)
		}
	}

	if !sawBegin || !sawEnd || !inBody || b64.Len() == 0 {
		return nil, ErrInvalidFormat
	}

	raw, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidFormat, err)
	}
	if len(raw) < saltLen+nonceLen+16 {
		return nil, ErrInvalidFormat
	}

	salt := raw[:saltLen]
	nonce := raw[saltLen : saltLen+nonceLen]
	ciphertext := raw[saltLen+nonceLen:]

	key := deriveKey(password, salt)
	defer zeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte(armorAAD))
	if err != nil {
		return nil, ErrWrongPassword
	}
	return plaintext, nil
}

func passwordFromEnv(profile string) []byte {
	if profile != "" {
		if env := os.Getenv("DOTFILES_PASSWORD_" + strings.ToUpper(profile)); env != "" {
			return []byte(env)
		}
	}
	if env := os.Getenv("DOTFILES_PASSWORD"); env != "" {
		return []byte(env)
	}
	return nil
}

// ReadPassword reads a password without echoing when connected to a terminal.
// Checks DOTFILES_PASSWORD_<PROFILE> then DOTFILES_PASSWORD if set.
func ReadPassword(profile, prompt string) ([]byte, error) {
	if env := passwordFromEnv(profile); env != nil {
		return env, nil
	}

	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		defer tty.Close()
		fmt.Fprint(tty, prompt)
		pw, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(tty)
		if err != nil {
			return nil, err
		}
		if len(pw) == 0 {
			return nil, ErrEmptyPassword
		}
		return pw, nil
	}

	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, prompt)
		pw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, err
		}
		if len(pw) == 0 {
			return nil, ErrEmptyPassword
		}
		return pw, nil
	}

	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	pw := []byte(strings.TrimRight(line, "\r\n"))
	if len(pw) == 0 {
		return nil, ErrEmptyPassword
	}
	return pw, nil
}

// ReadConfirmedPassword prompts twice for a password (unless set via env).
func ReadConfirmedPassword(profile, prompt string) ([]byte, error) {
	if env := passwordFromEnv(profile); env != nil {
		return env, nil
	}

	first, err := ReadPassword("", prompt)
	if err != nil {
		return nil, err
	}
	second, err := ReadPassword("", fmt.Sprintf("Confirm %s password: ", profile))
	if err != nil {
		zeroBytes(first)
		return nil, err
	}
	defer zeroBytes(second)

	if !bytes.Equal(first, second) {
		zeroBytes(first)
		return nil, errors.New("passwords do not match")
	}
	return first, nil
}
