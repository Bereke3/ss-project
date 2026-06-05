package proto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// HTTPClient содержит методы для работы с сервером
type HTTPClient struct {
	endpoint string
}

// NewHTTPClient создаёт новый HTTP клиент
func NewHTTPClient(host, port string) *HTTPClient {
	endpoint := "http://" + host + ":" + port
	return &HTTPClient{endpoint: endpoint}
}

// FetchUserBundle получает bundle ключей пользователя с сервера
func (c *HTTPClient) FetchUserBundle(username string) (*UserKeyBundle, error) {
	url := c.endpoint + "/prekey?user=" + username
	resp, err := http.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetch failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server status: %s", resp.Status)
	}

	var bundle UserKeyBundle
	if err := json.NewDecoder(resp.Body).Decode(&bundle); err != nil {
		return nil, fmt.Errorf("decode failed: %w", err)
	}

	return &bundle, nil
}

// PublishUserBundle загружает bundle ключей на сервер
func (c *HTTPClient) PublishUserBundle(username string, bundle *UserKeyBundle) error {
	data, err := json.Marshal(bundle)
	if err != nil {
		return fmt.Errorf("marshal failed: %w", err)
	}

	url := c.endpoint + "/upload_prekey?user=" + username
	resp, err := http.Post(url, "application/json", bytes.NewBuffer(data))
	if err != nil {
		return fmt.Errorf("upload failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("server rejected: %s - %s", resp.Status, string(body))
	}

	return nil
}

// ResetUserState удаляет старые сообщения и bundle пользователя на сервере
func (c *HTTPClient) ResetUserState(username string) error {
	url := c.endpoint + "/reset_user_state?user=" + username
	resp, err := http.Post(url, "application/json", nil)
	if err != nil {
		return fmt.Errorf("user state reset failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("server rejected: %s - %s", resp.Status, string(body))
	}

	return nil
}

// SendPayload отправляет зашифрованное сообщение другому пользователю
func (c *HTTPClient) SendPayload(recipient string, payload *EncryptedPayload) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal failed: %w", err)
	}

	url := c.endpoint + "/send_secure?to=" + recipient
	resp, err := http.Post(url, "application/json", bytes.NewBuffer(data))
	if err != nil {
		return fmt.Errorf("send failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("server rejected: %s - %s", resp.Status, string(body))
	}

	return nil
}

// RetrievePayload получает зашифрованное сообщение из mailbox
func (c *HTTPClient) RetrievePayload(username string) (*EncryptedPayload, error) {
	url := c.endpoint + "/fetch_secure?user=" + username
	resp, err := http.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetch failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server status: %s", resp.Status)
	}

	var payload EncryptedPayload
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode failed: %w", err)
	}

	return &payload, nil
}
