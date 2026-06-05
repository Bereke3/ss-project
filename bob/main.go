package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/hex"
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
	peerName      = "alice"
	userName      = "bob"
	x3dhLabel     = "x3dh-simplified"
	pollTimeout   = 400 * time.Millisecond
	emptyMsgDelay = 300 * time.Millisecond
	bundleRefresh = 3 * time.Second
)

var outputMu sync.Mutex

type SessionContext struct {
	sendRatchet *ratchet.Ratchet
	recvRatchet *ratchet.Ratchet
	isActive    bool
	bundleID    string
	myPub       []byte
	queueNotice bool
	mu          sync.Mutex
	pending     []string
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

func createResponderBundle() (*proto.UserKeyBundle, *SessionContext, []byte, []byte, []byte, []byte, error) {
	identityPriv, identityPub, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}

	preKeyPriv, preKeyPub, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}

	otpKeyPriv, otpKeyPub, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}

	sigPub, sigPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}

	preKeySig := ed25519.Sign(sigPriv, preKeyPub)

	bundle := &proto.UserKeyBundle{
		BundleID:         hex.EncodeToString(preKeyPub),
		IdentityKey:      identityPub,
		SignedPreKey:     preKeyPub,
		OneTimePreKey:    otpKeyPub,
		SigningPublicKey: sigPub,
		SignedPreKeySig:  preKeySig,
	}

	ctx := &SessionContext{
		isActive: false,
		bundleID: bundle.BundleID,
		myPub:    identityPub,
	}

	return bundle, ctx, identityPriv, preKeyPriv, otpKeyPriv, preKeyPub, nil
}

func buildResponderSession(peerPub []byte, identityPriv, preKeyPriv, otpKeyPriv, preKeyPub []byte) (*ratchet.Ratchet, *ratchet.Ratchet, error) {
	dh1, err := crypto.DH(identityPriv, peerPub)
	if err != nil {
		return nil, nil, fmt.Errorf("DH1 error: %w", err)
	}

	dh2, err := crypto.DH(preKeyPriv, peerPub)
	if err != nil {
		return nil, nil, fmt.Errorf("DH2 error: %w", err)
	}

	dh3, err := crypto.DH(otpKeyPriv, peerPub)
	if err != nil {
		return nil, nil, fmt.Errorf("DH3 error: %w", err)
	}

	combined := append([]byte{}, dh1...)
	combined = append(combined, dh2...)
	combined = append(combined, dh3...)

	shared, err := crypto.HKDF(combined, nil, x3dhLabel, 32)
	if err != nil {
		return nil, nil, fmt.Errorf("HKDF error: %w", err)
	}

	sendRatchet, err := ratchet.NewRatchet(shared, preKeyPub)
	if err != nil {
		return nil, nil, fmt.Errorf("send ratchet error: %w", err)
	}

	recvRatchet, err := ratchet.NewRatchet(shared, preKeyPub)
	if err != nil {
		return nil, nil, fmt.Errorf("recv ratchet error: %w", err)
	}

	return sendRatchet, recvRatchet, nil
}

func flushPendingMessages(ctx *SessionContext, client *proto.HTTPClient) {
	ctx.mu.Lock()
	pending := make([]string, len(ctx.pending))
	copy(pending, ctx.pending)
	ctx.pending = nil
	ctx.queueNotice = false
	ctx.mu.Unlock()

	sentCount := 0
	for _, m := range pending {
		if err := sendMessage(ctx, client, m); err != nil {
			printAsyncLine("[%s] Failed to send buffered message: %v\n", userName, err)
		} else {
			sentCount++
		}
	}

	if sentCount == 1 {
		printAsyncLine("[%s] Queued message sent\n", userName)
	} else if sentCount > 1 {
		printAsyncLine("[%s] Queued messages sent (%d)\n", userName, sentCount)
	}
}

func keepBundleAlive(client *proto.HTTPClient, bundle *proto.UserKeyBundle) {
	go func() {
		ticker := time.NewTicker(bundleRefresh)
		defer ticker.Stop()

		for range ticker.C {
			if err := client.PublishUserBundle(userName, bundle); err != nil {
				printAsyncLine("[%s] Bundle refresh failed: %v\n", userName, err)
			}
		}
	}()
}

func listenForInitiator(ctx *SessionContext, client *proto.HTTPClient, identityPriv, preKeyPriv, otpKeyPriv, preKeyPub []byte) {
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

			ctx.mu.Lock()
			active := ctx.isActive
			ctx.mu.Unlock()

			if !active {
				if payload.TargetBundleID != "" && payload.TargetBundleID != ctx.bundleID {
					continue
				}

				sendRatchet, recvRatchet, err := buildResponderSession(payload.EphemeralPubKey, identityPriv, preKeyPriv, otpKeyPriv, preKeyPub)
				if err != nil {
					printAsyncLine("[%s] %v\n", userName, err)
					continue
				}

				msgKey, err := recvRatchet.NextMessageKey()
				if err != nil {
					printAsyncLine("[%s] ratchet error\n", userName)
					continue
				}

				plaintext, err := crypto.Decrypt(msgKey, payload.AuthNonce, payload.CiphertextData, nil)
				if err != nil {
					printAsyncLine("[%s] ignored undecryptable initial message\n", userName)
					continue
				}

				ctx.mu.Lock()
				if !ctx.isActive {
					ctx.sendRatchet = sendRatchet
					ctx.recvRatchet = recvRatchet
					ctx.isActive = true
					ctx.queueNotice = false
				}
				ctx.mu.Unlock()

				sender := string(payload.SenderIdentity)
				if sender == "" {
					sender = "Peer"
				}
				printAsyncLine("[%s] Secure session with %s activated\n", userName, peerName)
				printAsyncLine("[%s] %s: %s\n", userName, sender, string(plaintext))
				flushPendingMessages(ctx, client)
				continue
			}

			ctx.mu.Lock()
			prevChainKey := append([]byte(nil), ctx.recvRatchet.ChainKey...)
			msgKey, err := ctx.recvRatchet.NextMessageKey()
			ctx.mu.Unlock()

			if err != nil {
				printAsyncLine("[%s] ratchet error\n", userName)
				continue
			}

			plaintext, err := crypto.Decrypt(msgKey, payload.AuthNonce, payload.CiphertextData, nil)
			if err != nil {
				ctx.mu.Lock()
				ctx.recvRatchet.ChainKey = prevChainKey
				ctx.mu.Unlock()
				printAsyncLine("[%s] decrypt error\n", userName)
				continue
			}

			sender := string(payload.SenderIdentity)
			if sender == "" {
				sender = "Peer"
			}
			printAsyncLine("[%s] %s: %s\n", userName, sender, string(plaintext))
		}
	}()
}

func sendMessage(ctx *SessionContext, client *proto.HTTPClient, message string) error {
	ctx.mu.Lock()
	if !ctx.isActive {
		ctx.mu.Unlock()
		return fmt.Errorf("session not active")
	}

	msgKey, err := ctx.sendRatchet.NextMessageKey()
	ctx.mu.Unlock()

	if err != nil {
		return err
	}

	nonce, ciphertext, err := crypto.Encrypt(msgKey, []byte(message), nil)
	if err != nil {
		return err
	}

	payload := &proto.EncryptedPayload{
		SenderIdentity:  []byte(userName),
		EphemeralPubKey: ctx.myPub,
		AuthNonce:       nonce,
		CiphertextData:  ciphertext,
	}

	return client.SendPayload(peerName, payload)
}

func main() {
	printLine("[%s] Connecting to server...\n", userName)
	client := proto.NewHTTPClient(serverHost, serverPort)

	if err := client.ResetUserState(userName); err != nil {
		printLine("[%s] User state reset failed: %v\n", userName, err)
		os.Exit(1)
	}

	printLine("[%s] Generating key material...\n", userName)
	bundle, ctx, identityPriv, preKeyPriv, otpKeyPriv, preKeyPub, err := createResponderBundle()
	if err != nil {
		printLine("[%s] Bundle creation failed\n", userName)
		os.Exit(1)
	}

	printLine("[%s] Publishing key bundle...\n", userName)
	if err := client.PublishUserBundle(userName, bundle); err != nil {
		printLine("[%s] Upload failed: %v\n", userName, err)
		os.Exit(1)
	}
	keepBundleAlive(client, bundle)

	printLine("[%s] Waiting for %s to start the session...\n", userName, peerName)

	// Use the private keys returned from createResponderBundle for session setup
	listenForInitiator(ctx, client, identityPriv, preKeyPriv, otpKeyPriv, preKeyPub)

	printLine("[%s] Type /quit to exit. Messages typed now will be queued until the session activates.\n", userName)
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

		// if session not active, buffer message to send later
		ctx.mu.Lock()
		active := ctx.isActive
		if !active {
			ctx.pending = append(ctx.pending, input)
			showNotice := !ctx.queueNotice
			ctx.queueNotice = true
			ctx.mu.Unlock()
			if showNotice {
				printLine("[%s] Waiting for %s — outgoing messages are being queued\n", userName, peerName)
			}
			continue
		}
		ctx.mu.Unlock()

		if err := sendMessage(ctx, client, input); err != nil {
			printLine("[%s] Send failed: %v\n", userName, err)
			continue
		}
	}
}
