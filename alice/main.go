package main

import (
	"bufio"
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"securechat/internal/crypto"
	"securechat/internal/proto"
	"securechat/internal/ratchet"
)

const (
	serverHost    = "localhost"
	serverPort    = "8080"
	peerName      = "bob"
	userName      = "alice"
	x3dhLabel     = "x3dh-simplified"
	pollTimeout   = 400 * time.Millisecond
	emptyMsgDelay = 300 * time.Millisecond
	bundleTimeout = 6 * time.Second
)

var outputMu sync.Mutex

type SecureChannel struct {
	sendRatchet  *ratchet.Ratchet
	recvRatchet  *ratchet.Ratchet
	peerBundleID string
	mu           sync.Mutex
}

func printLine(format string, args ...any) {
	outputMu.Lock()
	defer outputMu.Unlock()
	fmt.Printf(format, args...)
}

func printPrompt() {
	outputMu.Lock()
	defer outputMu.Unlock()
	fmt.Printf("[%s] You: ", userName)
}

func printAsyncLine(format string, args ...any) {
	outputMu.Lock()
	defer outputMu.Unlock()

	fmt.Print("\r\033[K")
	fmt.Printf(format, args...)
	if !strings.HasSuffix(format, "\n") {
		fmt.Print("\n")
	}
	fmt.Printf("[%s] You: ", userName)
}

func setupSecureChannel(peerBundle *proto.UserKeyBundle, myPriv []byte) (*SecureChannel, error) {
	dh1, err := crypto.DH(myPriv, peerBundle.IdentityKey)
	if err != nil {
		return nil, err
	}

	dh2, err := crypto.DH(myPriv, peerBundle.SignedPreKey)
	if err != nil {
		return nil, err
	}

	dh3, err := crypto.DH(myPriv, peerBundle.OneTimePreKey)
	if err != nil {
		return nil, err
	}

	combined := append([]byte{}, dh1...)
	combined = append(combined, dh2...)
	combined = append(combined, dh3...)

	shared, err := crypto.HKDF(combined, nil, x3dhLabel, 32)
	if err != nil {
		return nil, err
	}

	sendRatchet, err := ratchet.NewRatchet(shared, peerBundle.SignedPreKey)
	if err != nil {
		return nil, err
	}

	recvRatchet, err := ratchet.NewRatchet(shared, peerBundle.SignedPreKey)
	if err != nil {
		return nil, err
	}

	return &SecureChannel{
		sendRatchet:  sendRatchet,
		recvRatchet:  recvRatchet,
		peerBundleID: peerBundle.BundleID,
	}, nil
}

func listenForIncoming(channel *SecureChannel, client *proto.HTTPClient, peerDisplay string) {
	go func() {
		for {
			payload, err := client.RetrievePayload(userName)
			if err != nil {
				time.Sleep(pollTimeout)
				continue
			}

			if len(payload.CiphertextData) == 0 {
				time.Sleep(emptyMsgDelay)
				continue
			}

			channel.mu.Lock()
			prevChainKey := append([]byte(nil), channel.recvRatchet.ChainKey...)
			msgKey, err := channel.recvRatchet.NextMessageKey()
			channel.mu.Unlock()

			if err != nil {
				printAsyncLine("[%s] ratchet error: %v\n", userName, err)
				continue
			}

			plaintext, err := crypto.Decrypt(msgKey, payload.AuthNonce, payload.CiphertextData, nil)
			if err != nil {
				channel.mu.Lock()
				channel.recvRatchet.ChainKey = prevChainKey
				channel.mu.Unlock()
				printAsyncLine("[%s] decrypt error: %v\n", userName, err)
				continue
			}

			sender := string(payload.SenderIdentity)
			if sender == "" {
				sender = peerDisplay
			}
			printAsyncLine("[%s] %s: %s\n", userName, sender, string(plaintext))
		}
	}()
}

func sendMessage(channel *SecureChannel, client *proto.HTTPClient, message string, ephemeralPub []byte) error {
	channel.mu.Lock()
	msgKey, err := channel.sendRatchet.NextMessageKey()
	channel.mu.Unlock()

	if err != nil {
		return err
	}

	nonce, ciphertext, err := crypto.Encrypt(msgKey, []byte(message), nil)
	if err != nil {
		return err
	}

	payload := &proto.EncryptedPayload{
		SenderIdentity:  []byte(userName),
		TargetBundleID:  channel.peerBundleID,
		EphemeralPubKey: ephemeralPub,
		AuthNonce:       nonce,
		CiphertextData:  ciphertext,
	}

	return client.SendPayload(peerName, payload)
}

func refreshChannel(channel *SecureChannel, client *proto.HTTPClient, myPriv []byte) error {
	peerBundle, err := waitForPeerBundle(client)
	if err != nil {
		return err
	}

	if len(peerBundle.IdentityKey) != 32 ||
		len(peerBundle.SignedPreKey) != 32 ||
		len(peerBundle.OneTimePreKey) != 32 ||
		len(peerBundle.SigningPublicKey) != ed25519.PublicKeySize ||
		len(peerBundle.SignedPreKeySig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid bundle format")
	}

	if !ed25519.Verify(peerBundle.SigningPublicKey, peerBundle.SignedPreKey, peerBundle.SignedPreKeySig) {
		return fmt.Errorf("bundle signature invalid")
	}

	newChannel, err := setupSecureChannel(peerBundle, myPriv)
	if err != nil {
		return err
	}

	channel.mu.Lock()
	channel.sendRatchet = newChannel.sendRatchet
	channel.recvRatchet = newChannel.recvRatchet
	channel.peerBundleID = newChannel.peerBundleID
	channel.mu.Unlock()

	return nil
}

func waitForPeerBundle(client *proto.HTTPClient) (*proto.UserKeyBundle, error) {
	deadline := time.Now().Add(bundleTimeout)

	for {
		bundle, err := client.FetchUserBundle(peerName)
		if err == nil {
			return bundle, nil
		}

		if time.Now().After(deadline) {
			return nil, err
		}

		time.Sleep(pollTimeout)
	}
}

func main() {
	printLine("[%s] Connecting to server...\n", userName)
	client := proto.NewHTTPClient(serverHost, serverPort)

	if err := client.ResetUserState(userName); err != nil {
		printLine("[%s] User state reset failed: %v\n", userName, err)
		os.Exit(1)
	}

	printLine("[%s] Requesting peer key material...\n", userName)
	peerBundle, err := waitForPeerBundle(client)
	if err != nil {
		printLine("[%s] Failed: %v\n", userName, err)
		printLine("[%s] Ensure peer is running first\n", userName)
		os.Exit(1)
	}

	// Validate dimensions
	if len(peerBundle.IdentityKey) != 32 ||
		len(peerBundle.SignedPreKey) != 32 ||
		len(peerBundle.OneTimePreKey) != 32 ||
		len(peerBundle.SigningPublicKey) != ed25519.PublicKeySize ||
		len(peerBundle.SignedPreKeySig) != ed25519.SignatureSize {
		printLine("[%s] Invalid bundle format\n", userName)
		os.Exit(1)
	}

	if !ed25519.Verify(peerBundle.SigningPublicKey, peerBundle.SignedPreKey, peerBundle.SignedPreKeySig) {
		printLine("[%s] Bundle signature invalid\n", userName)
		os.Exit(1)
	}

	printLine("[%s] Bundle validated\n", userName)

	myPriv, myPub, err := crypto.GenerateKeyPair()
	if err != nil {
		printLine("[%s] Keypair generation failed\n", userName)
		os.Exit(1)
	}

	channel, err := setupSecureChannel(peerBundle, myPriv)
	if err != nil {
		printLine("[%s] Channel setup failed: %v\n", userName, err)
		os.Exit(1)
	}

	printLine("[%s] Channel established\n", userName)

	listenForIncoming(channel, client, "Peer")

	printLine("[%s] Ready. Type /quit to exit.\n", userName)
	reader := bufio.NewReader(os.Stdin)

	for {
		printPrompt()

		input, err := reader.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				break
			}
			continue
		}

		input = strings.TrimSpace(input)
		if input == "" {
			continue
		}

		if input == "/quit" {
			printLine("[%s] Shutting down\n", userName)
			return
		}

		if err := sendMessage(channel, client, input, myPub); err != nil {
			if strings.Contains(err.Error(), "stale recipient bundle") || strings.Contains(err.Error(), "recipient bundle unavailable") {
				printLine("[%s] Peer bundle changed. Refreshing channel...\n", userName)
				if refreshErr := refreshChannel(channel, client, myPriv); refreshErr != nil {
					printLine("[%s] Channel refresh failed: %v\n", userName, refreshErr)
					continue
				}

				if retryErr := sendMessage(channel, client, input, myPub); retryErr == nil {
					continue
				} else {
					err = retryErr
				}
			}

			printLine("[%s] Send failed: %v\n", userName, err)
			continue
		}
	}
}
