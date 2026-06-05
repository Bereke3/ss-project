package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"securechat/internal/proto"

	redis "github.com/redis/go-redis/v9"
)

const (
	redisAddr     = "localhost:6379"
	listenAddr    = ":8080"
	bundlePrefix  = "bundle:"
	mailboxPrefix = "mailbox:"
	bundleTTL     = 10 * time.Second
)

var (
	ctx = context.Background()
	db  *redis.Client
)

func init() {
	db = redis.NewClient(&redis.Options{
		Addr: redisAddr,
	})
}

func respondWithError(w http.ResponseWriter, code int, message string) {
	w.WriteHeader(code)
	w.Write([]byte(message))
}

func respondWithJSON(w http.ResponseWriter, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(data)
}

func handleBundleUpload(w http.ResponseWriter, r *http.Request) {
	username := r.URL.Query().Get("user")
	if username == "" {
		respondWithError(w, http.StatusBadRequest, "missing username")
		return
	}

	defer r.Body.Close()

	var bundle proto.UserKeyBundle
	if err := json.NewDecoder(r.Body).Decode(&bundle); err != nil {
		respondWithError(w, http.StatusBadRequest, "malformed JSON")
		return
	}

	// Validate dimensions
	if bundle.BundleID == "" ||
		len(bundle.IdentityKey) != 32 ||
		len(bundle.SignedPreKey) != 32 ||
		len(bundle.OneTimePreKey) != 32 ||
		len(bundle.SigningPublicKey) != ed25519.PublicKeySize ||
		len(bundle.SignedPreKeySig) != ed25519.SignatureSize {
		respondWithError(w, http.StatusBadRequest, "invalid bundle dimensions")
		return
	}

	// Encode to JSON
	bundleData, err := json.Marshal(&bundle)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "encoding failed")
		return
	}

	// Store in Redis
	if err := db.Set(ctx, bundlePrefix+username, bundleData, bundleTTL).Err(); err != nil {
		respondWithError(w, http.StatusInternalServerError, "storage failed")
		return
	}

	respondWithError(w, http.StatusOK, "OK")
}

func handleBundleRequest(w http.ResponseWriter, r *http.Request) {
	username := r.URL.Query().Get("user")
	if username == "" {
		respondWithError(w, http.StatusBadRequest, "missing username")
		return
	}

	key := bundlePrefix + username

	ttl, err := db.TTL(ctx, key).Result()
	if err != nil && err != redis.Nil {
		respondWithError(w, http.StatusInternalServerError, "ttl check failed")
		return
	}

	if ttl <= 0 {
		db.Del(ctx, key)
		respondWithError(w, http.StatusNotFound, "bundle not found")
		return
	}

	// Retrieve from Redis
	bundleData, err := db.Get(ctx, key).Result()
	if err == redis.Nil {
		respondWithError(w, http.StatusNotFound, "bundle not found")
		return
	}

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "retrieval failed")
		return
	}

	respondWithJSON(w, []byte(bundleData))
}

func handleMessageSubmit(w http.ResponseWriter, r *http.Request) {
	recipient := r.URL.Query().Get("to")
	if recipient == "" {
		respondWithError(w, http.StatusBadRequest, "missing recipient")
		return
	}

	defer r.Body.Close()

	var payload proto.EncryptedPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		respondWithError(w, http.StatusBadRequest, "malformed JSON")
		return
	}

	// Validate payload
	if len(payload.CiphertextData) == 0 || len(payload.AuthNonce) == 0 {
		respondWithError(w, http.StatusBadRequest, "incomplete payload")
		return
	}

	if payload.TargetBundleID != "" {
		bundleData, err := db.Get(ctx, bundlePrefix+recipient).Result()
		if err == redis.Nil {
			respondWithError(w, http.StatusConflict, "recipient bundle unavailable")
			return
		}
		if err != nil {
			respondWithError(w, http.StatusInternalServerError, "bundle check failed")
			return
		}

		var currentBundle proto.UserKeyBundle
		if err := json.Unmarshal([]byte(bundleData), &currentBundle); err != nil {
			respondWithError(w, http.StatusInternalServerError, "bundle decode failed")
			return
		}

		if currentBundle.BundleID != payload.TargetBundleID {
			respondWithError(w, http.StatusConflict, "stale recipient bundle")
			return
		}
	}

	// Encode to JSON
	payloadData, err := json.Marshal(&payload)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "encoding failed")
		return
	}

	// Queue in Redis
	if err := db.LPush(ctx, mailboxPrefix+recipient, payloadData).Err(); err != nil {
		respondWithError(w, http.StatusInternalServerError, "queue failed")
		return
	}

	respondWithError(w, http.StatusOK, "OK")
}

func handleMessageRetrieve(w http.ResponseWriter, r *http.Request) {
	username := r.URL.Query().Get("user")
	if username == "" {
		respondWithError(w, http.StatusBadRequest, "missing username")
		return
	}

	// Pop from Redis
	payloadData, err := db.RPop(ctx, mailboxPrefix+username).Result()
	if err == redis.Nil {
		respondWithJSON(w, []byte("{}"))
		return
	}

	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "retrieval failed")
		return
	}

	respondWithJSON(w, []byte(payloadData))
}

func handleUserStateReset(w http.ResponseWriter, r *http.Request) {
	username := r.URL.Query().Get("user")
	if username == "" {
		respondWithError(w, http.StatusBadRequest, "missing username")
		return
	}

	if err := db.Del(ctx, mailboxPrefix+username, bundlePrefix+username).Err(); err != nil {
		respondWithError(w, http.StatusInternalServerError, "reset failed")
		return
	}

	fmt.Printf("[SERVER] User state reset: %s\n", username)
	respondWithError(w, http.StatusOK, "OK")
}

func main() {
	// Test Redis connection
	if err := db.Ping(ctx).Err(); err != nil {
		fmt.Printf("[SERVER] Redis unavailable at %s: %v\n", redisAddr, err)
		os.Exit(1)
	}

	// Register handlers
	http.HandleFunc("/upload_prekey", handleBundleUpload)
	http.HandleFunc("/prekey", handleBundleRequest)
	http.HandleFunc("/send_secure", handleMessageSubmit)
	http.HandleFunc("/fetch_secure", handleMessageRetrieve)
	http.HandleFunc("/reset_user_state", handleUserStateReset)

	fmt.Printf("[SERVER] Starting on %s (Redis: %s)\n", listenAddr, redisAddr)
	if err := http.ListenAndServe(listenAddr, nil); err != nil {
		fmt.Printf("[SERVER] Failed: %v\n", err)
		os.Exit(1)
	}
}
